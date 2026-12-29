package msibuild

import (
	"context"
	"crypto/rand"
	"crypto/sha1" // UUIDv5 compatibility with previously shipped components.
	"crypto/sha256"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func require(ok bool, msg string) {
	if !ok {
		panic(msg)
	}
}

func uuid(b []byte, version byte) string {
	b[6] = b[6]&15 | version<<4
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("{%X-%X-%X-%X-%X}", b[:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func guid() string {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	check(err)
	return uuid(b, 4)
}

func componentGUID(path string) string {
	// Standard directory ID retains case. Descendants are lower case UTF-16LE.
	ns := []byte{0x30, 0x64, 0xe5, 0xc6, 0xfb, 0x63, 0x4f, 0xe9, 0xac, 0x49, 0xe4, 0x46, 0xa7, 0x92, 0xef, 0xa5}
	data, err := binary.Append(ns, binary.LittleEndian, utf16.Encode([]rune(path)))
	check(err)
	sum := sha1.Sum(data)
	return uuid(sum[:], 5)
}

func identifier(s string) string {
	h := sha256.Sum256([]byte(s))
	return fmt.Sprintf("X%X", h[:16])
}

var safeID = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]{0,71}$")
var short = regexp.MustCompile("^[A-Za-z0-9_]{1,8}([.][A-Za-z0-9_]{1,3})?$")

func filename(s string) string {
	require(filepath.Base(s) == s && s != "." && s != ".." && !strings.ContainsAny(s, "|:*/?"), "invalid file name "+s)
	if short.MatchString(s) {
		return s
	}
	return identifier(s)[:8] + "|" + s
}

type node struct {
	XMLName  xml.Name
	Attr     []xml.Attr `xml:",any,attr"`
	Children []node     `xml:",any"`
}

func (n node) get(key string) string {
	for _, a := range n.Attr {
		if a.Name.Local == key {
			return a.Value
		}
	}
	return ""
}

func (n node) one(name string) node {
	var result node
	for _, c := range n.Children {
		if c.XMLName.Local == name {
			require(result.XMLName.Local == "", "duplicate "+name)
			result = c
		}
	}
	require(result.XMLName.Local != "", "missing "+name)
	return result
}

type builder struct {
	rows                map[string][][]any
	work, root, feature string
	files               []string
	targets             map[string]bool
	secure              []string
}

func (b *builder) add(t string, values ...any) { b.rows[t] = append(b.rows[t], values) }
func (b *builder) file(n node, component, path string) string {
	src := n.get("Source")
	if !filepath.IsAbs(src) {
		require(filepath.IsLocal(src), "invalid relative source")
		src = filepath.Join(b.root, src)
	}
	name := filepath.Base(src)
	target := filepath.Join(path, strings.ToLower(name))
	require(!b.targets[target], "duplicate target "+target)
	b.targets[target] = true
	id := n.get("Id")
	if id == "" {
		id = identifier(target)
	}
	require(safeID.MatchString(id), "invalid cabinet member "+id)
	dst := filepath.Join(b.work, id)
	// Stage under ASCII MSI File keys so makecab never parses user paths.
	in, err := os.Open(src)
	check(err)
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	check(err)
	size, err := in.WriteTo(out)
	closeErr := out.Close()
	check(err)
	check(closeErr)
	require(size <= 2147483647, "file too large")
	ver, lang, hash := fileInfo(dst)
	if hash != nil {
		b.add("MsiFileHash", id, 0, int(hash[0]), int(hash[1]), int(hash[2]), int(hash[3]))
	}
	b.files = append(b.files, id)
	b.add("File", id, component, filename(name), int(size), ver, lang, 512, len(b.files))
	for _, child := range n.Children {
		if child.XMLName.Local == "Shortcut" && child.get("Advertise") == "yes" {
			b.shortcut(child, component, b.feature, child.get("Directory"))
		} else {
			b.permission(child, "File", id)
		}
	}
	return id
}

func (b *builder) cabinet() {
	require(len(b.files) > 0, "no files")
	ddf := ".Set Cabinet=on\r\n.Set Compress=on\r\n.Set CompressionType=MSZIP\r\n.Set CabinetNameTemplate=payload.cab\r\n.Set DiskDirectoryTemplate=.\r\n.Set MaxDiskSize=0\r\n.Set MaxCabinetSize=0\r\n.Set MaxErrors=1\r\n" + strings.Join(b.files, "\r\n") + "\r\n"
	check(os.WriteFile(filepath.Join(b.work, "package.ddf"), []byte(ddf), 0600))
	cmd := exec.CommandContext(context.Background(), filepath.Join(os.Getenv("SystemRoot"), "System32", "makecab.exe"), "/F", "package.ddf")
	cmd.Dir = b.work
	if out, err := cmd.CombinedOutput(); err != nil {
		panic(fmt.Errorf("makecab: %w: %s", err, out))
	}
	b.add("Media", 1, len(b.files), "", "#payload.cab", "", "")
}

func (b *builder) permission(n node, table, id string) {
	require(n.XMLName.Local == "PermissionEx" && n.get("Sddl") != "", "invalid permission on "+id)
	b.add("MsiLockPermissionsEx", identifier(table+":"+id), id, table, n.get("Sddl"), "")
}

func (b *builder) shortcut(n node, component, target, directory string) {
	var iconIndex any = ""
	if n.get("IconIndex") != "" {
		require(n.get("IconIndex") == "0", "invalid icon index")
		iconIndex = 0
	}
	b.add("Shortcut", n.get("Id"), directory, filename(n.get("Name")), component, target, n.get("Arguments"), "", "", n.get("Icon"), iconIndex, "", n.get("WorkingDirectory"), "", "", "", "")
}

func (b *builder) component(n node, dir, path string) {
	id, code := n.get("Id"), n.get("Guid")
	require(n.get("Bitness") == "always64", "expected x64 component")
	bits, key := 256, ""
	if n.get("Permanent") == "yes" {
		bits |= 16
	}
	if n.get("NeverOverwrite") == "yes" {
		bits |= 128
	}
	for _, c := range n.Children {
		k := c.get("Id")
		switch c.XMLName.Local {
		case "CreateFolder":
			b.add("CreateFolder", dir, id)
			for _, p := range c.Children {
				b.permission(p, "CreateFolder", dir)
			}
		case "File":
			require(key == "" && c.get("KeyPath") == "yes", "invalid file key")
			key = b.file(c, id, path)
			if code == "*" {
				code = componentGUID(filepath.Join(path, strings.ToLower(filepath.Base(c.get("Source")))))
			}
		case "ServiceInstall":
			start := map[string]int{"auto": 2, "demand": 3}[c.get("Start")]
			require(start != 0 && c.get("Type") == "ownProcess" && c.get("ErrorControl") == "normal" && c.get("Account") == "LocalSystem", "unsupported service")
			b.add("ServiceInstall", k, c.get("Name"), c.get("DisplayName"), 16, start, 1, "", "", c.get("Account"), "", c.get("Arguments"), id, "")
			for _, p := range c.Children {
				b.permission(p, "ServiceInstall", k)
			}
		case "ServiceControl":
			require(c.get("Stop") == "both" && c.get("Remove") == "uninstall" && c.get("Wait") == "yes", "unsupported service control")
			event := 162
			if c.get("Start") == "install" {
				event++
			}
			b.add("ServiceControl", k, c.get("Name"), event, "", 1, id)
		case "Environment":
			require(c.get("System") == "yes" && c.get("Action") == "set" && c.get("Part") == "last", "unsupported environment")
			b.add("Environment", k, "=-*"+c.get("Name"), "[~];"+c.get("Value"), id)
		case "RegistryValue":
			require(key == "" && c.get("Root") == "HKLM" && c.get("KeyPath") == "yes", "invalid registry key")
			value := c.get("Value")
			if c.get("Type") == "integer" {
				value = "#" + value
			}
			key = identifier(id)
			bits |= 4
			b.add("Registry", key, 2, c.get("Key"), c.get("Name"), value, id)
		case "Shortcut":
			b.shortcut(c, id, c.get("Target"), dir)
		default:
			panic("unsupported component child " + c.XMLName.Local)
		}
	}
	b.add("Component", id, "{"+strings.ToUpper(strings.Trim(code, "{}"))+"}", dir, bits, "", key)
	b.add("FeatureComponents", b.feature, id)
}

func (b *builder) directory(n node, parent, path string) {
	id, name := n.get("Id"), n.get("Name")
	if n.XMLName.Local == "StandardDirectory" {
		path = id
		name = map[string]string{"ProgramFiles64Folder": "PFiles64", "CommonAppDataFolder": "CommApp", "ProgramMenuFolder": "PMenu", "StartupFolder": "StartUp"}[id]
		require(name != "", "unsupported directory "+id)
	} else {
		path = filepath.Join(path, strings.ToLower(name))
		if id == "" {
			id = identifier(path)
		}
		name = filename(name)
	}
	b.add("Directory", id, parent, name)
	for _, c := range n.Children {
		switch c.XMLName.Local {
		case "Directory":
			b.directory(c, id, path)
		case "Component":
			b.component(c, id, path)
		default:
			panic("unsupported directory entry " + c.XMLName.Local)
		}
	}
}
