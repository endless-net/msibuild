package msibuild

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestComponentIdentity(t *testing.T) {
	path := "ProgramFiles64Folder\\endlessnet\\apps\\endlessnet\\endlessnet.ssh\\app.exe"
	if got := componentGUID(path); got != "{02F56C04-6D95-518D-A5BD-16154BA26065}" {
		t.Fatalf("changed SSH component: %s", got)
	}
}

func TestNativePackage(t *testing.T) {
	root := t.TempDir()
	output := filepath.Join(root, "example.msi")
	source := `<Installer><Package Name="Example" Manufacturer="EndlessNet" Version="0.2.1" Scope="perMachine" UpgradeCode="{FF04C960-7DCB-4071-93AE-908A79D38F9D}">
 <MajorUpgrade Schedule="afterInstallInitialize" DowngradeErrorMessage="Установлена более новая версия."/>
 <MediaTemplate EmbedCab="yes"/>
 <StandardDirectory Id="ProgramFiles64Folder"><Directory Id="AppRoot" Name="Example">
 <Component Id="App" Guid="*" Bitness="always64">
 <File Id="Exe" Source="sample.txt" KeyPath="yes"><PermissionEx Sddl="D:P(A;;GA;;;SY)"/></File>
 </Component></Directory></StandardDirectory>
 <StandardDirectory Id="StartupFolder">
 <Component Id="Start" Guid="86EA39D9-CB37-404F-ADFD-F93F18A04F92" Bitness="always64">
 <Shortcut Id="StartupShortcut" Name="Example" Target="[#Exe]" WorkingDirectory="AppRoot"/>
 <RegistryValue Root="HKLM" Key="Software\Example" Name="Shortcut" Type="integer" Value="1" KeyPath="yes"/>
 </Component></StandardDirectory>
 <Feature Id="Main" Level="1"><ComponentRef Id="App"/><ComponentRef Id="Start"/></Feature>
 </Package></Installer>`
	if err := os.WriteFile(filepath.Join(root, "sample.txt"), []byte("sample"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Build([]byte(source), root, output); err != nil {
		t.Fatal(err)
	}
	var cab bytes.Buffer
	rows, err := Inspect(output, &cab)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(cab.Bytes(), []byte("MSCF")) {
		t.Fatal("missing embedded CAB")
	}
	if rows["Shortcut"][0]["Directory_"] != "StartupFolder" || rows["LaunchCondition"][0]["Description"] != "Установлена более новая версия." || rows["Media"][0]["Cabinet"] != "#payload.cab" || rows["MsiLockPermissionsEx"][0]["LockObject"] != "Exe" {
		t.Fatal("wrong package data")
	}
	contains := func(table, key, value, field, want string) {
		t.Helper()
		for _, row := range rows[table] {
			if row[key] == value && row[field] == want {
				return
			}
		}
		t.Errorf("missing %s.%s=%s for %s", table, field, want, value)
	}
	contains("Component", "Component", "Start", "ComponentId", "{86EA39D9-CB37-404F-ADFD-F93F18A04F92}")
	contains("InstallExecuteSequence", "Action", "RemoveExistingProducts", "Sequence", "1501")
	if err := Build([]byte("<invalid/>"), root, output); err == nil {
		t.Fatal("accepted invalid manifest")
	}
	if _, err := Inspect(output, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(output, shortWriter{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, nil }

func TestActionOrdering(t *testing.T) {
	var pkg node
	err := xml.Unmarshal([]byte(`<Package><MajorUpgrade/><InstallExecuteSequence>
 <Custom Action="Undo" Before="Unregister"/>
 <Custom Action="Unregister" Before="RemoveFiles"/>
 <Custom Action="Initialize" After="WriteRegistryValues"/>
 <Custom Action="Register" After="WriteRegistryValues"/>
 </InstallExecuteSequence></Package>`), &pkg)
	if err != nil {
		t.Fatal(err)
	}
	b := builder{rows: map[string][][]any{"Registry": {{}}}}
	b.sequences(pkg)
	positions := map[string]int{}
	for _, row := range b.rows["InstallExecuteSequence"] {
		positions[row[0].(string)] = row[2].(int)
	}
	for name, want := range map[string]int{"Undo": 3498, "Unregister": 3499, "Initialize": 5811, "Register": 5812} {
		if positions[name] != want {
			t.Errorf("%s sequence = %d, want %d", name, positions[name], want)
		}
	}
}
