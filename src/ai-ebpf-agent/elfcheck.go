package main

import (
	"debug/elf"
	"fmt"
	"os"
	"strings"
)

// ObjectInfo is the result of the ELF preflight check performed on the
// compiled filter.bpf.o. It proves the object has the shape that xdp-loader
// (libbpf/libxdp) or tc's BPF loader can consume:
//
//   - ELF64 relocatable object with machine EM_BPF
//   - an executable program section with the name the loader selects
//   - a license section accepted by the kernel ("GPL")
//
// It deliberately does not need libbpf, bpftool or root: it only parses the
// ELF with the Go standard library. The kernel verifier still runs only when
// the object is actually loaded on a LoongFire host.
type ObjectInfo struct {
	ELFClass       string `json:"elf_class"`
	Machine        string `json:"machine"`
	SizeBytes      int64  `json:"size_bytes"`
	ProgramSection string `json:"program_section"`
	ProgramBytes   uint64 `json:"program_bytes"`
	License        string `json:"license"`
	HasBTF         bool   `json:"has_btf"`
	ProgramRelocs  int    `json:"program_relocations"`
}

func inspectBPFObject(path, progSection string) (*ObjectInfo, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("compiled object %s: %w", path, err)
	}
	f, err := elf.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s is not a valid ELF object: %w", path, err)
	}
	defer f.Close()

	if f.Class != elf.ELFCLASS64 {
		return nil, fmt.Errorf("%s is not an ELF64 object (class %s)", path, f.Class)
	}
	if f.Machine != elf.EM_BPF {
		return nil, fmt.Errorf("%s is not an eBPF object (machine %s, want EM_BPF)", path, f.Machine)
	}
	if f.Type != elf.ET_REL {
		return nil, fmt.Errorf("%s is not a relocatable object (type %s, want ET_REL)", path, f.Type)
	}

	sec := f.Section(progSection)
	if sec == nil {
		return nil, fmt.Errorf("%s has no %q section; executable sections present: %s",
			path, progSection, strings.Join(execSections(f), ", "))
	}
	if sec.Size == 0 {
		return nil, fmt.Errorf("%s: section %q is empty", path, progSection)
	}
	if sec.Flags&elf.SHF_EXECINSTR == 0 {
		return nil, fmt.Errorf("%s: section %q is not executable (flags %v)", path, progSection, sec.Flags)
	}

	lic := f.Section("license")
	if lic == nil {
		return nil, fmt.Errorf("%s has no \"license\" section; the kernel rejects programs without a license", path)
	}
	licData, err := lic.Data()
	if err != nil {
		return nil, fmt.Errorf("%s: reading license section: %w", path, err)
	}
	license := strings.TrimRight(string(licData), "\x00")
	if !strings.HasPrefix(license, "GPL") {
		return nil, fmt.Errorf("%s: license is %q, want a GPL-compatible license", path, license)
	}

	relocs := 0
	secIdx := -1
	for i, s := range f.Sections {
		if s == sec {
			secIdx = i
			break
		}
	}
	for _, s := range f.Sections {
		if s.Type != elf.SHT_REL && s.Type != elf.SHT_RELA {
			continue
		}
		if secIdx >= 0 && int(s.Info) == secIdx && s.Entsize > 0 {
			relocs += int(s.Size / s.Entsize)
		}
	}

	return &ObjectInfo{
		ELFClass:       f.Class.String(),
		Machine:        f.Machine.String(),
		SizeBytes:      st.Size(),
		ProgramSection: progSection,
		ProgramBytes:   sec.Size,
		License:        license,
		HasBTF:         f.Section(".BTF") != nil,
		ProgramRelocs:  relocs,
	}, nil
}

func execSections(f *elf.File) []string {
	var out []string
	for _, s := range f.Sections {
		if s.Flags&elf.SHF_EXECINSTR != 0 && s.Size > 0 {
			out = append(out, s.Name)
		}
	}
	if len(out) == 0 {
		return []string{"(none)"}
	}
	return out
}
