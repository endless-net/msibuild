package msibuild

import (
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func (b *builder) sequences(pkg node) {
	const cost = "CostInitialize:800 FileCost:900 CostFinalize:1000 "
	const init = "InstallValidate:1400 InstallInitialize:1500 "
	const publish = "PublishFeatures:6300 PublishProduct:6400 InstallFinalize:6600 "
	const detect = "FindRelatedProducts:25 LaunchConditions:100 ValidateProductID:700 MigrateFeatureStates:1200 "
	const execute = "InstallExecuteSequence"
	shortcut := ""
	if len(b.rows["Shortcut"]) != 0 {
		shortcut = "CreateShortcuts:4500 "
	}
	actions := map[string]string{
		"AdminUISequence":      cost + "ExecuteAction:1300",
		"AdminExecuteSequence": cost + init + "InstallAdminPackage:3900 InstallFiles:4000 InstallFinalize:6600",
		"AdvtExecuteSequence":  "CostInitialize:800 CostFinalize:1000 " + init + shortcut + publish,
		"InstallUISequence":    detect + cost + "ExecuteAction:1300",
		execute:                detect + cost + init + "ProcessComponents:1600 UnpublishFeatures:1800 RemoveFiles:3500 RemoveFolders:3600 CreateFolders:3700 InstallFiles:4000 RegisterUser:6000 RegisterProduct:6100 " + shortcut + publish,
	}
	if shortcut != "" {
		actions[execute] += "RemoveShortcuts:3200 "
	}
	schedule := pkg.one("MajorUpgrade").get("Schedule")
	require(schedule == "" || schedule == "afterInstallInitialize", "unsupported upgrade schedule")
	if schedule == "afterInstallInitialize" {
		actions[execute] += "RemoveExistingProducts:1501 "
	} else {
		actions[execute] += "RemoveExistingProducts:1401 "
	}
	if len(b.rows["ServiceInstall"]) > 0 {
		actions[execute] += "StopServices:1900 DeleteServices:2000 InstallServices:5800 StartServices:5900 "
	}
	if len(b.rows["Registry"]) > 0 {
		actions[execute] += "RemoveRegistryValues:2600 WriteRegistryValues:5810 "
	}
	if len(b.rows["Environment"]) > 0 {
		actions[execute] += "RemoveEnvironmentStrings:3300 WriteEnvironmentStrings:5200 "
	}
	positions := map[string]int{}
	for table, list := range actions {
		for _, item := range strings.Fields(list) {
			name, s, _ := strings.Cut(item, ":")
			pos, err := strconv.Atoi(s)
			check(err)
			cond := ""
			if strings.HasSuffix(name, "Services") {
				cond = "VersionNT"
			}
			b.add(table, name, cond, pos)
			if table == execute {
				positions[name] = pos
			}
		}
	}
	for _, seq := range pkg.Children {
		if seq.XMLName.Local != execute {
			continue
		}
		// Resolve forward references for Before in reverse order. After
		// chains follow declaration order, including ties at the same anchor.
		for _, before := range []bool{false, true} {
			for i := range seq.Children {
				if before {
					i = len(seq.Children) - 1 - i
				}
				a := seq.Children[i]
				if a.XMLName.Local == "WriteRegistryValues" {
					require(a.get("Sequence") == "5810", "invalid registry sequence")
					continue
				}
				require(a.XMLName.Local == "Custom", "unsupported action")
				require((a.get("Before") != "") != (a.get("After") != ""), "expected one action anchor")
				if before != (a.get("Before") != "") {
					continue
				}
				anchor, step := a.get("After"), 1
				if before {
					anchor, step = a.get("Before"), -1
				}
				name := a.get("Action")
				require(positions[anchor] != 0 && positions[name] == 0, "unresolved or repeated action "+name)
				pos := positions[anchor] + step
				for slices.ContainsFunc(b.rows[execute], func(row []any) bool { return row[2] == pos }) {
					pos += step
				}
				require(pos > 1 && pos < 6600, "invalid sequence for "+name)
				positions[name] = pos
				b.add(execute, name, a.get("Condition"), pos)
			}
		}
	}
}

func (b *builder) custom(n node) {
	source, target, kind := n.get("BinaryRef"), n.get("DllEntry"), 1
	if n.get("FileRef") != "" {
		source, target = n.get("FileRef"), n.get("ExeCommand")
		phase, ok := map[string]int{"deferred": 0, "rollback": 256, "commit": 512}[n.get("Execute")]
		require(ok && n.get("Impersonate") == "no", "unsupported custom action")
		kind = 18 | 1024 | 2048 | phase
	}
	require(n.get("Return") == "check" || n.get("Return") == "ignore", "invalid return policy")
	if n.get("Return") == "ignore" {
		kind |= 64
	}
	b.add("CustomAction", n.get("Id"), kind, source, target, "")
}

func (b *builder) render(pkg node) {
	require(pkg.get("Scope") == "perMachine" && pkg.one("MediaTemplate").get("EmbedCab") == "yes", "expected machine package with embedded cabinet")
	code := "{" + strings.ToUpper(strings.Trim(pkg.get("UpgradeCode"), "{}")) + "}"
	version := pkg.get("Version")
	for key, v := range map[string]string{"ALLUSERS": "1", "Manufacturer": pkg.get("Manufacturer"), "ProductCode": guid(), "ProductLanguage": "0", "ProductName": pkg.get("Name"), "ProductVersion": version, "UpgradeCode": code} {
		b.add("Property", key, v)
	}
	b.add("Directory", "TARGETDIR", "", "SourceDir")
	feature := pkg.one("Feature")
	b.feature = feature.get("Id")
	b.add("Feature", b.feature, "", feature.get("Title"), "", 2, 1, "", 0)
	b.secure = []string{"NEWER_PRODUCT", "OLDER_PRODUCT"}
	b.add("Upgrade", code, "", version, "", 1, "", "OLDER_PRODUCT")
	b.add("Upgrade", code, version, "", "", 2, "", "NEWER_PRODUCT")
	b.add("LaunchCondition", "Installed OR NOT NEWER_PRODUCT", pkg.one("MajorUpgrade").get("DowngradeErrorMessage"))
	for _, n := range pkg.Children {
		id := n.get("Id")
		switch tag := n.XMLName.Local; tag {
		case "Feature", "MediaTemplate", "MajorUpgrade", "InstallExecuteSequence":
		case "StandardDirectory":
			b.directory(n, "TARGETDIR", "")
		case "Binary", "Icon":
			b.add(tag, id, stream(n.get("SourceFile")))
		case "Property":
			if n.get("Value") != "" {
				b.add("Property", id, n.get("Value"))
			}
			if n.get("Secure") == "yes" {
				b.secure = append(b.secure, id)
			}
		case "Launch":
			b.add("LaunchCondition", n.get("Condition"), n.get("Message"))
		case "Upgrade":
			u := n.one("UpgradeVersion")
			require(u.get("IncludeMinimum") == "yes", "expected inclusive minimum")
			attr := 256
			if u.get("OnlyDetect") == "yes" {
				attr |= 2
			}
			b.add("Upgrade", id, u.get("Minimum"), "", "", attr, "", u.get("Property"))
			b.secure = append(b.secure, u.get("Property"))
		case "CustomAction":
			b.custom(n)
		default:
			panic("unsupported package child " + tag)
		}
	}
	b.add("Property", "SecureCustomProperties", strings.Join(b.secure, ";"))
	// One feature owns the complete payload. Never silently omit a component.
	refs := map[string]bool{}
	for _, ref := range feature.Children {
		id := ref.get("Id")
		require(ref.XMLName.Local == "ComponentRef" && id != "" && !refs[id], "invalid component reference "+id)
		refs[id] = true
	}
	for _, row := range b.rows["Component"] {
		id := row[0].(string)
		require(refs[id], "unreferenced component "+id)
		delete(refs, id)
	}
	require(len(refs) == 0, "missing component")
	b.sequences(pkg)
	b.cabinet()
}

func (b *builder) save(path, name, manufacturer string) {
	db := open(path, 3)
	defer db.close()
	db.importText(b.work, "\r\n\r\n65001\t_ForceCodepage\r\n")
	db.summary(name, manufacturer)
	for t, rows := range b.rows {
		db.write(b.work, t, rows)
	}
	db.insert("_Streams", []string{"Name", "Data"}, [][]any{{"payload.cab", stream(filepath.Join(b.work, "payload.cab"))}})
	call("MsiDatabaseCommit", db)
}

// The low-level MSI record helpers unwind on failure. Convert failures
// at the API boundary after deferred handles and staging files are released.
func failure(err *error) {
	if v := recover(); v != nil {
		if cause, ok := v.(error); ok {
			*err = fmt.Errorf("msibuild: %w", cause)
		} else {
			*err = fmt.Errorf("msibuild: %v", v)
		}
	}
}

func build(data []byte, root, output string) (err error) {
	defer failure(&err)
	var doc node
	check(xml.Unmarshal(data, &doc))
	require(doc.XMLName.Local == "Installer", "expected Installer manifest")
	pkg := doc.one("Package")
	dir, err := os.MkdirTemp("", "endlessnet-cab-")
	check(err)
	defer func() { _ = os.RemoveAll(dir) }()
	b := builder{work: dir, root: root, rows: map[string][][]any{}, targets: map[string]bool{}}
	b.render(pkg)
	stage, err := os.MkdirTemp(filepath.Dir(output), ".msibuild-")
	check(err)
	defer func() { _ = os.RemoveAll(stage) }()
	tmp := filepath.Join(stage, "output.msi")
	b.save(tmp, pkg.get("Name"), pkg.get("Manufacturer"))
	call("MsiVerifyPackageW", tmp)
	return os.Rename(tmp, output)
}
