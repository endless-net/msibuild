package msibuild

import (
	"io"
	"strings"
	"syscall"
	"unsafe"
)

func (v handle) fetch() handle {
	var rec handle
	rc := invoke("MsiViewFetch", v, unsafe.Pointer(&rec))
	if rc == 259 {
		return 0
	}
	if rc != 0 {
		panic(syscall.Errno(rc))
	}
	return rec
}

func (db handle) query(sql string) handle {
	v := db.view(sql)
	call("MsiViewExecute", v, 0)
	return v
}

func (db handle) rowsFor(table string) []map[string]string {
	v := db.query("SELECT * FROM `" + table + "`")
	defer v.close()
	var result []map[string]string
	fields := tables[table].fields
	for r := v.fetch(); r != 0; r = v.fetch() {
		row := map[string]string{}
		for i, field := range strings.Fields(fields) {
			name, _, _ := strings.Cut(field, ":")
			var buf [1024]uint16
			size := uint32(len(buf))
			call("MsiRecordGetStringW", r, i+1, unsafe.Pointer(&buf[0]), unsafe.Pointer(&size))
			row[name] = syscall.UTF16ToString(buf[:])
		}
		r.close()
		result = append(result, row)
	}
	return result
}

// Read back the embedded cabinet without executing any package actions.
func inspect(path string, cabinet io.Writer) (data Tables, err error) {
	defer failure(&err)
	db := open(path, 0)
	defer db.close()
	data = Tables{}
	list := db.query("SELECT `Name` FROM `_Tables`")
	defer list.close()
	for r := list.fetch(); r != 0; r = list.fetch() {
		var buf [128]uint16
		size := uint32(len(buf))
		call("MsiRecordGetStringW", r, 1, unsafe.Pointer(&buf[0]), unsafe.Pointer(&size))
		r.close()
		name := syscall.UTF16ToString(buf[:])
		if _, ok := tables[name]; ok && name != "Binary" && name != "Icon" {
			data[name] = db.rowsFor(name)
		}
	}
	if cabinet == nil {
		return data, nil
	}
	v := db.query("SELECT `Data` FROM `_Streams` WHERE `Name`='payload.cab'")
	defer v.close()
	rec := v.fetch()
	require(rec != 0, "missing cabinet")
	defer rec.close()
	buf := make([]byte, 65536)
	for {
		n := uint32(len(buf))
		call("MsiRecordReadStream", rec, 1, unsafe.Pointer(&buf[0]), unsafe.Pointer(&n))
		if n == 0 {
			break
		}
		written, writeErr := cabinet.Write(buf[:n])
		check(writeErr)
		if written != int(n) {
			return nil, io.ErrShortWrite
		}
	}
	return data, nil
}
