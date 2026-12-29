package msibuild

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// Windows Installer uses 32-bit handles even on amd64.
type handle uint32
type stream string

var msi = syscall.NewLazyDLL(filepath.Join(os.Getenv("SystemRoot"), "System32", "msi.dll"))

// Marshal strings at the DLL boundary. Keep both UTF-16 buffers and output
// parameters alive until the synchronous Windows Installer call returns.
func invoke(name string, args ...any) uint32 {
	var words []uintptr
	for i, a := range args {
		switch v := a.(type) {
		case string:
			p, err := syscall.UTF16PtrFromString(v)
			check(err)
			args[i] = p
			words = append(words, uintptr(unsafe.Pointer(p)))
		case handle:
			words = append(words, uintptr(v))
		case int:
			words = append(words, uintptr(v))
		case unsafe.Pointer:
			words = append(words, uintptr(v))
		default:
			panic(fmt.Sprintf("invalid %s parameter %T", name, v))
		}
	}
	result, _, _ := msi.NewProc(name).Call(words...)
	runtime.KeepAlive(args)
	return uint32(result)
}

func call(name string, args ...any) {
	if rc := invoke(name, args...); rc != 0 {
		panic(fmt.Errorf("%s: %w", name, syscall.Errno(rc)))
	}
}

func (h handle) close() { call("MsiCloseHandle", h) }
func open(path string, mode int) handle {
	var db handle
	call("MsiOpenDatabaseW", path, mode, unsafe.Pointer(&db))
	return db
}

func (db handle) view(sql string) handle {
	var view handle
	call("MsiDatabaseOpenViewW", db, sql, unsafe.Pointer(&view))
	return view
}

func (db handle) summary(name, manufacturer string) {
	var info handle
	call("MsiGetSummaryInformationW", db, 0, 12, unsafe.Pointer(&info))
	defer info.close()
	for k, v := range map[int]string{2: "Installation Database", 3: name, 4: manufacturer, 7: "x64;0", 9: guid(), 18: "msibuild"} {
		call("MsiSummaryInfoSetPropertyW", info, k, 30, 0, 0, v)
	}
	// VT_I2 code page, VT_I4 minimum installer version, compressed media and security.
	call("MsiSummaryInfoSetPropertyW", info, 1, 2, 65001, 0, 0)
	for k, v := range map[int]int{14: 500, 15: 2, 19: 2} {
		call("MsiSummaryInfoSetPropertyW", info, k, 3, v, 0, 0)
	}
	call("MsiSummaryInfoPersist", info)
}

func (db handle) insert(table string, columns []string, rows [][]any) {
	quote := "`"
	sql := "INSERT INTO " + quote + table + quote + " (" + quote + strings.Join(columns, quote+","+quote) + quote + ") VALUES (" + strings.Repeat("?,", len(columns)-1) + "?)"
	view := db.view(sql)
	defer view.close()
	for _, row := range rows {
		if len(row) != len(columns) {
			panic("wrong column count in " + table)
		}
		insertRow(view, row)
	}
}

func insertRow(view handle, row []any) {
	rec := handle(invoke("MsiCreateRecord", len(row)))
	if rec == 0 {
		panic("MsiCreateRecord failed")
	}
	defer rec.close()
	for i, a := range row {
		switch v := a.(type) {
		case int:
			call("MsiRecordSetInteger", rec, i+1, v)
		case stream:
			call("MsiRecordSetStreamW", rec, i+1, string(v))
		case string:
			if v != "" {
				call("MsiRecordSetStringW", rec, i+1, v)
			}
		default:
			panic("unsupported field")
		}
	}
	call("MsiViewExecute", view, rec)
	call("MsiViewClose", view)
}

func fileInfo(path string) (string, string, []int32) {
	var ver, lang [256]uint16
	nv, nl := uint32(len(ver)), uint32(len(lang))
	rc := invoke("MsiGetFileVersionW", path, unsafe.Pointer(&ver[0]), unsafe.Pointer(&nv), unsafe.Pointer(&lang[0]), unsafe.Pointer(&nl))
	if rc == 0 && ver[0] != 0 {
		return syscall.UTF16ToString(ver[:]), syscall.UTF16ToString(lang[:]), nil
	}
	if rc != 0 && rc != 1006 && rc != 1812 && rc != 1813 {
		panic(fmt.Errorf("file version %s: %w", path, syscall.Errno(rc)))
	}
	hash := [5]int32{20}
	call("MsiGetFileHashW", path, 0, unsafe.Pointer(&hash[0]))
	return "", "", hash[1:]
}

// Column types follow the Windows Installer text archive format.
// The first n columns form the primary key.
type schema struct {
	n      int
	fields string
}

var sequence = schema{1, "Action:s72 Condition:S255 Sequence:I2"}
var tables = map[string]schema{
	"Property":             {1, "Property:s72 Value:l0"},
	"Upgrade":              {5, "UpgradeCode:s38 VersionMin:S20 VersionMax:S20 Language:S255 Attributes:i4 Remove:S255 ActionProperty:s72"},
	"LaunchCondition":      {1, "Condition:s255 Description:l255"},
	"Icon":                 {1, "Name:s72 Data:v0"},
	"Binary":               {1, "Name:s72 Data:v0"},
	"MsiLockPermissionsEx": {1, "MsiLockPermissionsEx:s72 LockObject:s72 Table:s32 SDDLText:s0 Condition:S255"},
	"CreateFolder":         {2, "Directory_:s72 Component_:s72"},
	"File":                 {1, "File:s72 Component_:s72 FileName:l255 FileSize:i4 Version:S72 Language:S20 Attributes:I2 Sequence:i4"},
	"ServiceInstall":       {1, "ServiceInstall:s72 Name:s255 DisplayName:L255 ServiceType:i4 StartType:i4 ErrorControl:i4 LoadOrderGroup:S255 Dependencies:S255 StartName:S255 Password:S255 Arguments:S255 Component_:s72 Description:L255"},
	"Component":            {1, "Component:s72 ComponentId:S38 Directory_:s72 Attributes:i2 Condition:S255 KeyPath:S72"},
	"ServiceControl":       {1, "ServiceControl:s72 Name:l255 Event:i2 Arguments:L255 Wait:I2 Component_:s72"},
	"Directory":            {1, "Directory:s72 Directory_Parent:S72 DefaultDir:l255"},
	"Environment":          {1, "Environment:s72 Name:l255 Value:L255 Component_:s72"},
	"Registry":             {1, "Registry:s72 Root:i2 Key:l255 Name:L255 Value:L0 Component_:s72"},
	"Shortcut":             {1, "Shortcut:s72 Directory_:s72 Name:l128 Component_:s72 Target:s72 Arguments:S255 Description:L255 Hotkey:I2 Icon_:S72 IconIndex:I2 ShowCmd:I2 WkDir:S72 DisplayResourceDLL:S255 DisplayResourceId:I2 DescriptionResourceDLL:S255 DescriptionResourceId:I2"},
	"Feature":              {1, "Feature:s38 Feature_Parent:S38 Title:L64 Description:L255 Display:I2 Level:i2 Directory_:S72 Attributes:i2"},
	"CustomAction":         {1, "Action:s72 Type:i2 Source:S72 Target:S255 ExtendedType:I4"},
	"FeatureComponents":    {2, "Feature_:s38 Component_:s72"},
	"AdminUISequence":      sequence, "AdminExecuteSequence": sequence, "AdvtExecuteSequence": sequence, "InstallUISequence": sequence, "InstallExecuteSequence": sequence,
	"Media":       {1, "DiskId:i2 LastSequence:i4 DiskPrompt:L64 Cabinet:S255 VolumeLabel:S32 Source:S72"},
	"MsiFileHash": {1, "File_:s72 Options:i2 HashPart1:i4 HashPart2:i4 HashPart3:i4 HashPart4:i4"},
}

func (db handle) write(work, table string, rows [][]any) {
	defer func() {
		if err := recover(); err != nil {
			panic(fmt.Errorf("%s: %v", table, err))
		}
	}()
	var cols, types []string
	s := tables[table]
	for _, field := range strings.Fields(s.fields) {
		name, typ, _ := strings.Cut(field, ":")
		cols = append(cols, name)
		types = append(types, typ)
	}
	db.importText(work, strings.Join(cols, "\t")+"\r\n"+strings.Join(types, "\t")+"\r\n"+table+"\t"+strings.Join(cols[:s.n], "\t")+"\r\n")
	db.insert(table, cols, rows)
}

func (db handle) importText(work, data string) {
	check(os.WriteFile(filepath.Join(work, "schema.idt"), []byte(data), 0600))
	call("MsiDatabaseImportW", db, work, "schema.idt")
}
