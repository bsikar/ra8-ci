// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"unicode/utf16"
)

type recordedCmd struct {
	name          string
	args          []string
	encodedLen    int
	decodedScript string
}

type fakeCommandRunner struct {
	calls []recordedCmd
	fn    func(ctx context.Context, name string, args []string, decodedScript string) ([]byte, []byte, error)
}

func (f *fakeCommandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	script := ""
	encLen := 0
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-EncodedCommand" {
			encLen = len(args[i+1])
			script = decodeTransportScript(args[i+1])
			break
		}
	}
	f.calls = append(f.calls, recordedCmd{name: name, args: args, encodedLen: encLen, decodedScript: script})
	if f.fn != nil {
		return f.fn(ctx, name, args, script)
	}
	return []byte("{}"), nil, nil
}

func decodeTransportScript(encoded string) string {
	decoded := decodeUTF16LEBase64(encoded)
	const marker = "FromBase64String('"
	if idx := strings.Index(decoded, marker); idx >= 0 && strings.Contains(decoded, "GZipStream") {
		rest := decoded[idx+len(marker):]
		if end := strings.Index(rest, "')"); end > 0 {
			gzBytes, err := base64.StdEncoding.DecodeString(rest[:end])
			if err == nil {
				if zr, err := gzip.NewReader(bytes.NewReader(gzBytes)); err == nil {
					defer zr.Close()
					if plain, err := io.ReadAll(zr); err == nil {
						return string(plain)
					}
				}
			}
		}
	}
	return decoded
}

func decodeUTF16LEBase64(encoded string) string {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw)%2 != 0 {
		return ""
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	return string(utf16.Decode(units))
}

func sampleSSHHost() HostConfig {
	return HostConfig{
		Name:             "win",
		Role:             string(RoleDesktopPro),
		Transport:        string(TransportSSH),
		SSHHost:          "198.51.100.12",
		SSHPort:          2222,
		SSHUser:          "ci-admin",
		SSHIdentityFile:  "/tmp/fake-id",
		VSwitch:          "External-2.5GbE",
		TemplatePath:     `D:\Hyper-V\Templates\ra8-debian12-base.vhdx`,
		VHDDir:           `D:\Hyper-V\VHDs`,
		VMDir:            `D:\Hyper-V\VMs`,
		SeedDir:          `D:\Hyper-V\VHDs\seeds`,
		MaxVCPUs:         12,
		MaxMemoryMB:      16384,
		MaxDiskGB:        20,
		MaxConcurrentVMs: 2,
	}
}

func TestEncodePowerShellCommandRoundtrip(t *testing.T) {
	orig := "$x = 'hello''world'; Write-Output $x"
	enc := encodePowerShellCommand(orig)
	got := decodeUTF16LEBase64(enc)
	if got != orig {
		t.Fatalf("roundtrip = %q, want %q", got, orig)
	}
}

func TestSSHPowerShellExecutorOperations(t *testing.T) {
	ctx := context.Background()
	host := sampleSSHHost()
	runner := &fakeCommandRunner{}
	exec := &SSHPowerShellExecutor{Runner: runner}

	// 1. ProbeHost with leading BOM/banner and Apollo streaming JSON.
	runner.fn = func(_ context.Context, name string, args []string, script string) ([]byte, []byte, error) {
		if name != "ssh" {
			t.Fatalf("binary = %q, want ssh", name)
		}
		if !strings.Contains(strings.Join(args, " "), "-p 2222 -i /tmp/fake-id -o IdentitiesOnly=yes ci-admin@198.51.100.12") {
			t.Fatalf("unexpected ssh args: %v", args)
		}
		if !strings.Contains(script, "$ErrorActionPreference = 'Stop'") {
			t.Fatalf("missing strict ErrorActionPreference in script")
		}
		return []byte("\xef\xbb\xbfbanner line\n{\"host\":\"win\",\"role\":\"desktop_pro\",\"draining\":true,\"reasons\":[\"apollo_streaming\"],\"apollo_streaming\":true,\"active_games\":[\"game.exe\"],\"free_memory_mb\":20480,\"free_disk_gb\":250,\"running_vm_count\":1,\"checked_at\":\"2026-12-11T18:40:00Z\"}\n"), nil, nil
	}
	status, err := exec.ProbeHost(ctx, host)
	if err != nil {
		t.Fatalf("ProbeHost: %v", err)
	}
	if !status.Draining || !status.ApolloStreaming || status.FreeMemoryMB != 20480 || len(status.ActiveGames) != 1 {
		t.Fatalf("unexpected HostStatus: %+v", status)
	}
	if len(runner.calls) == 0 || !strings.Contains(strings.Join(runner.calls[0].args, " "), "-T -n ") {
		t.Fatalf("expected zero-stdin ssh -T -n flags, got %v", runner.calls[0].args)
	}
	if runner.calls[0].encodedLen > maxTotalEncodedCmdChars {
		t.Fatalf("encoded command len %d exceeds cmd.exe cap", runner.calls[0].encodedLen)
	}

	// 2. VerifyTemplate requires strict 3-field sidecar (hash + size + mtime ticks).
	var verifyScript string
	runner.fn = func(_ context.Context, _ string, _ []string, script string) ([]byte, []byte, error) {
		verifyScript = script
		return []byte(`{"path":"D:\\Hyper-V\\Templates\\ra8-debian12-base.vhdx","exists":true,"read_only":true,"size_bytes":1073741824,"sha256":"` + testTemplateSHA + `"}`), nil, nil
	}
	tpl, err := exec.VerifyTemplate(ctx, host, testTemplateSHA)
	if err != nil || !tpl.Exists || !tpl.ReadOnly || tpl.SHA256 != testTemplateSHA {
		t.Fatalf("VerifyTemplate = (%+v, %v)", tpl, err)
	}
	if !strings.Contains(verifyScript, `^([0-9a-fA-F]{64})\s+(\d+)\s+(\d+)\s*$`) || !strings.Contains(verifyScript, "Get-FileHash") {
		t.Fatalf("VerifyTemplate script must require size+mtime ticks on sidecar and fallback to Get-FileHash")
	}

	// 3. SwitchPresent.
	runner.fn = func(_ context.Context, _ string, _ []string, _ string) ([]byte, []byte, error) {
		return []byte(`{"present":true}`), nil, nil
	}
	present, err := exec.SwitchPresent(ctx, host, host.VSwitch)
	if err != nil || !present {
		t.Fatalf("SwitchPresent = (%v, %v)", present, err)
	}

	// 4. ListManagedVMs handling Windows PowerShell 5.1 single-object JSON output.
	runner.fn = func(_ context.Context, _ string, _ []string, _ string) ([]byte, []byte, error) {
		return []byte(`{"name":"ra8-hv-1","state":"Running","processor_count":4,"memory_mb":8192,"notes":"{\"managed_by\":\"ra8-ci\"}"}`), nil, nil
	}
	vms, err := exec.ListManagedVMs(ctx, host)
	if err != nil || len(vms) != 1 || vms[0].Name != "ra8-hv-1" {
		t.Fatalf("ListManagedVMs single object = (%+v, %v)", vms, err)
	}

	// 5. GetVM not found sentinel mapping.
	runner.fn = func(_ context.Context, _ string, _ []string, _ string) ([]byte, []byte, error) {
		return []byte(notFoundSentinel + "\n"), nil, errors.New("exit status 3")
	}
	if _, err := exec.GetVM(ctx, host, "ra8-hv-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetVM not found error = %v, want ErrNotFound", err)
	}

	// 6. CreateDiffVM checks exact Hyper-V cmdlets & Base64 framing.
	var capturedCreateScript string
	runner.fn = func(_ context.Context, _ string, _ []string, script string) ([]byte, []byte, error) {
		capturedCreateScript = script
		return []byte(`{"name":"ra8-hv-1","state":"Off","processor_count":4,"memory_mb":8192,"notes":"{\"managed_by\":\"ra8-ci\"}"}`), nil, nil
	}
	created, err := exec.CreateDiffVM(ctx, host, CreateVMRequest{
		Name:               "ra8-hv-1",
		Generation:         2,
		Cores:              4,
		MemoryMB:           8192,
		VSwitch:            host.VSwitch,
		ParentVHDPath:      host.TemplatePath,
		DiffVHDPath:        `D:\Hyper-V\VHDs\ra8-hv-1.vhdx`,
		VMDir:              host.VMDir,
		SeedISOPath:        `D:\Hyper-V\VHDs\seeds\ra8-hv-1-seed.iso`,
		GuestOS:            "linux",
		UserName:           "ra8ci",
		SSHPublicKey:       "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test@host",
		SecureBootTemplate: "Off",
		NotesJSON:          `{"managed_by":"ra8-ci"}`,
	})
	if err != nil || created.NormalizedState() != "stopped" {
		t.Fatalf("CreateDiffVM = (%+v, %v)", created, err)
	}
	for _, want := range []string{"New-VHD", "-Differencing", "IMAPI2FS.MsftFileSystemImage", "Ra8CiIsoWriter", "ComTypes", "New-VM", "Set-VMProcessor", "Set-VMMemory", "Set-VMFirmware", "Add-VMDvdDrive"} {
		if !strings.Contains(capturedCreateScript, want) {
			t.Fatalf("CreateDiffVM script missing %q", want)
		}
	}
	lastCall := runner.calls[len(runner.calls)-1]
	t.Logf("CreateDiffVM encoded command length = %d chars", lastCall.encodedLen)
	if lastCall.encodedLen > maxTotalEncodedCmdChars {
		t.Fatalf("CreateDiffVM encoded command len %d exceeds cmd.exe cap %d", lastCall.encodedLen, maxTotalEncodedCmdChars)
	}

	// 7. StartVM, StopVM (-TurnOff), GetVMIPv4, DestroyVM, ListOrphanVHDs.
	runner.fn = func(_ context.Context, _ string, _ []string, _ string) ([]byte, []byte, error) {
		return []byte(`{"name":"ra8-hv-1","state":"Running"}`), nil, nil
	}
	if vm, err := exec.StartVM(ctx, host, "ra8-hv-1"); err != nil || vm.NormalizedState() != "running" {
		t.Fatalf("StartVM = (%+v, %v)", vm, err)
	}

	var stopScript string
	runner.fn = func(_ context.Context, _ string, _ []string, script string) ([]byte, []byte, error) {
		stopScript = script
		return []byte(`{"name":"ra8-hv-1","state":"Off"}`), nil, nil
	}
	if vm, err := exec.StopVM(ctx, host, "ra8-hv-1", true); err != nil || vm.NormalizedState() != "stopped" || !strings.Contains(stopScript, "-TurnOff -Force") {
		t.Fatalf("StopVM = (%+v, %v, script=%s)", vm, err, stopScript)
	}

	runner.fn = func(_ context.Context, _ string, _ []string, _ string) ([]byte, []byte, error) {
		return []byte(`{"ipv4":"192.0.2.55"}`), nil, nil
	}
	if ip, err := exec.GetVMIPv4(ctx, host, "ra8-hv-1"); err != nil || ip != "192.0.2.55" {
		t.Fatalf("GetVMIPv4 = (%q, %v)", ip, err)
	}

	runner.fn = func(_ context.Context, _ string, _ []string, _ string) ([]byte, []byte, error) {
		return []byte(`{"destroyed":true}`), nil, nil
	}
	if err := exec.DestroyVM(ctx, host, "ra8-hv-1", artifactsForVM(host, "ra8-hv-1")); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}

	var orphanScript string
	runner.fn = func(_ context.Context, _ string, _ []string, script string) ([]byte, []byte, error) {
		orphanScript = script
		return []byte(`{"path":"D:\\Hyper-V\\VHDs\\ra8-hv-old.vhdx","modified_at":"2026-12-11T10:00:00Z","size_bytes":4096}`), nil, nil
	}
	orphans, err := exec.ListOrphanVHDs(ctx, host)
	if err != nil || len(orphans) != 1 {
		t.Fatalf("ListOrphanVHDs = (%+v, %v)", orphans, err)
	}
	if !strings.Contains(orphanScript, "Get-VMHardDiskDrive") || !strings.Contains(orphanScript, "Get-VMDvdDrive") {
		t.Fatalf("ListOrphanVHDs script must exclude attached VM disks and DVDs")
	}
}

func TestSSHPowerShellExecutorSafetyGuards(t *testing.T) {
	ctx := context.Background()
	host := sampleSSHHost()
	exec := &SSHPowerShellExecutor{Runner: &fakeCommandRunner{}}

	// Never delete parent golden template.
	if err := exec.RemoveFile(ctx, host, host.TemplatePath); !errors.Is(err, ErrDenied) {
		t.Fatalf("RemoveFile(template) = %v, want ErrDenied", err)
	}
	// Never delete outside VHDDir/SeedDir.
	if err := exec.RemoveFile(ctx, host, `C:\Windows\System32\kernel32.dll`); !errors.Is(err, ErrDenied) {
		t.Fatalf("RemoveFile(outside) = %v, want ErrDenied", err)
	}
	// Never destroy using template path, parent VMDir itself, or paths outside configured dirs.
	for _, bad := range []VMArtifacts{
		{DiffVHDPath: host.TemplatePath},
		{DiffVHDPath: `C:\Other\ra8-hv-1.vhdx`},
		{SeedISOPath: `D:\Hyper-V\VHDs\ra8-hv-1-seed.iso`},
		{VMDir: host.VMDir},
		{VMDir: `C:\Windows\Temp\ra8-hv-1`},
	} {
		if err := exec.DestroyVM(ctx, host, "ra8-hv-1", bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("DestroyVM(%+v) = %v, want ErrInvalid", bad, err)
		}
	}
	// Refuse peer host over SSH.
	peerHost := host
	peerHost.Role = string(RolePeer)
	if _, err := exec.ProbeHost(ctx, peerHost); !errors.Is(err, ErrDenied) {
		t.Fatalf("ProbeHost(peer) = %v, want ErrDenied", err)
	}
	// Permission denied maps to ErrDenied.
	deniedExec := &SSHPowerShellExecutor{Runner: &fakeCommandRunner{
		fn: func(_ context.Context, _ string, _ []string, _ string) ([]byte, []byte, error) {
			return nil, []byte("Permission denied (publickey)."), errors.New("exit status 255")
		},
	}}
	if _, err := deniedExec.SwitchPresent(ctx, host, host.VSwitch); !errors.Is(err, ErrDenied) {
		t.Fatalf("permission denied error = %v, want ErrDenied", err)
	}
}

func TestPeerAgentExecutorStubAndDelegation(t *testing.T) {
	ctx := context.Background()
	peerHost := HostConfig{
		Name:      "peer-1",
		Role:      string(RolePeer),
		Transport: string(TransportPullAgent),
		VSwitch:   "Default Switch",
	}

	stub := &PeerAgentExecutor{}
	if _, err := stub.ProbeHost(ctx, peerHost); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stub ProbeHost = %v, want ErrUnavailable", err)
	}
	if _, err := stub.ListManagedVMs(ctx, peerHost); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stub ListManagedVMs = %v, want ErrUnavailable", err)
	}

	fake := newFakeHost("peer-1")
	wired := &PeerAgentExecutor{Broker: fake}
	st, err := wired.ProbeHost(ctx, peerHost)
	if err != nil || st.Host != "peer-1" {
		t.Fatalf("wired ProbeHost = (%+v, %v)", st, err)
	}

	// Exercise remaining PeerAgentExecutor stub and delegation methods.
	req := CreateVMRequest{
		Name:          "ra8-hv-peer-1",
		Generation:    2,
		Cores:         2,
		MemoryMB:      4096,
		VSwitch:       "Default Switch",
		ParentVHDPath: `D:\Hyper-V\Templates\ra8-debian12-base.vhdx`,
		DiffVHDPath:   `D:\Hyper-V\VHDs\ra8-hv-peer-1.vhdx`,
		VMDir:         `D:\Hyper-V\VMs`,
		SeedISOPath:   `D:\Hyper-V\VHDs\seeds\ra8-hv-peer-1-seed.iso`,
		GuestOS:       "linux",
		UserName:      "ra8ci",
		SSHPublicKey:  testSSHPubKey,
		NotesJSON:     `{"managed_by":"ra8-ci"}`,
	}
	if _, err := stub.VerifyTemplate(ctx, peerHost, testTemplateSHA); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stub VerifyTemplate = %v", err)
	}
	if _, err := stub.SwitchPresent(ctx, peerHost, "Default Switch"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stub SwitchPresent = %v", err)
	}
	if _, err := stub.GetVM(ctx, peerHost, req.Name); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stub GetVM = %v", err)
	}
	if _, err := stub.CreateDiffVM(ctx, peerHost, req); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stub CreateDiffVM = %v", err)
	}
	if _, err := stub.StartVM(ctx, peerHost, req.Name); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stub StartVM = %v", err)
	}
	if _, err := stub.StopVM(ctx, peerHost, req.Name, true); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stub StopVM = %v", err)
	}
	if err := stub.DestroyVM(ctx, peerHost, req.Name, VMArtifacts{}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stub DestroyVM = %v", err)
	}
	if _, err := stub.GetVMIPv4(ctx, peerHost, req.Name); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stub GetVMIPv4 = %v", err)
	}
	if _, err := stub.ListOrphanVHDs(ctx, peerHost); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stub ListOrphanVHDs = %v", err)
	}
	if err := stub.RemoveFile(ctx, peerHost, req.DiffVHDPath); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stub RemoveFile = %v", err)
	}

	if _, err := wired.VerifyTemplate(ctx, peerHost, testTemplateSHA); err != nil {
		t.Fatalf("wired VerifyTemplate: %v", err)
	}
	if ok, err := wired.SwitchPresent(ctx, peerHost, "Default Switch"); err != nil || !ok {
		t.Fatalf("wired SwitchPresent = (%v, %v)", ok, err)
	}
	if _, err := wired.CreateDiffVM(ctx, peerHost, req); err != nil {
		t.Fatalf("wired CreateDiffVM: %v", err)
	}
	if vms, err := wired.ListManagedVMs(ctx, peerHost); err != nil || len(vms) != 1 {
		t.Fatalf("wired ListManagedVMs = (%d, %v)", len(vms), err)
	}
	if _, err := wired.GetVM(ctx, peerHost, req.Name); err != nil {
		t.Fatalf("wired GetVM: %v", err)
	}
	if _, err := wired.StartVM(ctx, peerHost, req.Name); err != nil {
		t.Fatalf("wired StartVM: %v", err)
	}
	if ip, err := wired.GetVMIPv4(ctx, peerHost, req.Name); err != nil || ip == "" {
		t.Fatalf("wired GetVMIPv4 = (%q, %v)", ip, err)
	}
	if _, err := wired.StopVM(ctx, peerHost, req.Name, true); err != nil {
		t.Fatalf("wired StopVM: %v", err)
	}
	if files, err := wired.ListOrphanVHDs(ctx, peerHost); err != nil || len(files) != 2 {
		t.Fatalf("wired ListOrphanVHDs = (%d, %v)", len(files), err)
	}
	if err := wired.RemoveFile(ctx, peerHost, req.SeedISOPath); err != nil {
		t.Fatalf("wired RemoveFile: %v", err)
	}
	if err := wired.DestroyVM(ctx, peerHost, req.Name, VMArtifacts{DiffVHDPath: req.DiffVHDPath, SeedISOPath: req.SeedISOPath}); err != nil {
		t.Fatalf("wired DestroyVM: %v", err)
	}
}

func TestDefaultExecutorFactoryAndCustomDrainScript(t *testing.T) {
	sshExec, err := defaultExecutorFactory(sampleSSHHost())
	if err != nil {
		t.Fatalf("defaultExecutorFactory(ssh): %v", err)
	}
	if _, ok := sshExec.(*SSHPowerShellExecutor); !ok {
		t.Fatalf("expected *SSHPowerShellExecutor, got %T", sshExec)
	}
	peerExec, err := defaultExecutorFactory(HostConfig{Name: "p", Transport: string(TransportPullAgent)})
	if err != nil {
		t.Fatalf("defaultExecutorFactory(pull_agent): %v", err)
	}
	if _, ok := peerExec.(*PeerAgentExecutor); !ok {
		t.Fatalf("expected *PeerAgentExecutor, got %T", peerExec)
	}
	if _, err := defaultExecutorFactory(HostConfig{Name: "bad", Transport: "winrm"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("defaultExecutorFactory(bad) = %v, want ErrInvalid", err)
	}

	ctx := context.Background()
	host := sampleSSHHost()
	host.DrainCheckScript = `D:\Hyper-V\scripts\check-desktop-drain.ps1`
	var scriptSeen string
	exec := &SSHPowerShellExecutor{Runner: &fakeCommandRunner{
		fn: func(_ context.Context, _ string, _ []string, script string) ([]byte, []byte, error) {
			scriptSeen = script
			return []byte(`{"host":"win","role":"desktop_pro","draining":false,"free_memory_mb":16384,"free_disk_gb":100}`), nil, nil
		},
	}}
	if _, err := exec.ProbeHost(ctx, host); err != nil {
		t.Fatalf("ProbeHost with DrainCheckScript: %v", err)
	}
	if !strings.Contains(scriptSeen, `check-desktop-drain.ps1`) {
		t.Fatalf("expected DrainCheckScript invocation, got: %s", scriptSeen)
	}

	// Verify Windows user-data helper and array/null JSON unmarshaling.
	winUserData := buildCloudInitUserData("windows", "ra8-hv-win", "ra8ci", testSSHPubKey)
	if !strings.Contains(winUserData, "administrators_authorized_keys") {
		t.Fatalf("unexpected Windows user-data: %s", winUserData)
	}
	if got, err := unmarshalArrayOrSingle[HostVM]([]byte("null")); err != nil || len(got) != 0 {
		t.Fatalf("unmarshal null = (%v, %v)", got, err)
	}
	if got, err := unmarshalArrayOrSingle[HostVM]([]byte(`[{"name":"a"},{"name":"b"}]`)); err != nil || len(got) != 2 {
		t.Fatalf("unmarshal array = (%v, %v)", got, err)
	}
}

func TestBuildSSHTunnelArgsAndKnownHosts(t *testing.T) {
	host := sampleSSHHost()
	host.SSHKnownHostsFile = "/var/lib/ra8-ci/controller-home/.ssh/known_hosts"
	host.SSHTunnel = true

	args := buildSSHTunnelArgs(host, 41234, "172.30.48.25", 22)
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"-N -T",
		"-o ExitOnForwardFailure=yes",
		"-L 127.0.0.1:41234:172.30.48.25:22",
		"-p 2222",
		"-i /tmp/fake-id -o IdentitiesOnly=yes",
		"-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/var/lib/ra8-ci/controller-home/.ssh/known_hosts",
		"ci-admin@198.51.100.12",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("tunnel args %q missing %q", joined, want)
		}
	}
}

func TestCreateDiffVMAppliesDefaultSwitchSandboxACLs(t *testing.T) {
	ctx := context.Background()
	host := sampleSSHHost()
	runner := &fakeCommandRunner{}
	exec := &SSHPowerShellExecutor{Runner: runner}
	var captured string
	runner.fn = func(_ context.Context, _ string, _ []string, script string) ([]byte, []byte, error) {
		captured = script
		return []byte(`{"name":"ra8-hv-01","id":"vm-1","state":"Off","processor_count":4,"memory_mb":8192,"notes":"{}","vhd_paths":["D:\\Hyper-V\\VHDs\\ra8-hv-01.vhdx"],"dvd_paths":["D:\\Hyper-V\\VHDs\\seeds\\ra8-hv-01-seed.iso"],"ipv4_addresses":[]}`), nil, nil
	}
	req := CreateVMRequest{
		Name:               "ra8-hv-01",
		GuestOS:            "linux",
		UserName:           "ra8ci",
		SSHPublicKey:       testSSHPubKey,
		Cores:              4,
		MemoryMB:           8192,
		Generation:         2,
		SecureBootTemplate: "Off",
		VSwitch:            "Default Switch",
		ParentVHDPath:      `D:\Hyper-V\Templates\ra8-debian12-base.vhdx`,
		DiffVHDPath:        `D:\Hyper-V\VHDs\ra8-hv-01.vhdx`,
		SeedISOPath:        `D:\Hyper-V\VHDs\seeds\ra8-hv-01-seed.iso`,
		VMDir:              `D:\Hyper-V\VMs\ra8-hv-01`,
		NotesJSON:          `{"managed_by":"ra8-ci"}`,
	}
	if _, err := exec.CreateDiffVM(ctx, host, req); err != nil {
		t.Fatalf("CreateDiffVM (inline ACL): %v", err)
	}
	for _, want := range []string{
		"Add-VMNetworkAdapterExtendedAcl",
		"10.0.0.0/8",
		"192.168.0.0/16",
		"172.16.0.0/12",
		"100.64.0.0/10",
		"169.254.0.0/16",
	} {
		if !strings.Contains(captured, want) {
			t.Fatalf("CreateDiffVM Default Switch script missing %q", want)
		}
	}
	if runner.calls[0].encodedLen > maxTotalEncodedCmdChars {
		t.Fatalf("CreateDiffVM encoded command len %d exceeds cap %d", runner.calls[0].encodedLen, maxTotalEncodedCmdChars)
	}

	// Explicit sandbox_script invokes the host script fail-closed.
	host.SandboxScript = `D:\Hyper-V\scripts\apply-guest-sandbox.ps1`
	if _, err := exec.CreateDiffVM(ctx, host, req); err != nil {
		t.Fatalf("CreateDiffVM (sandbox_script): %v", err)
	}
	if !strings.Contains(captured, `D:\Hyper-V\scripts\apply-guest-sandbox.ps1`) {
		t.Fatalf("CreateDiffVM did not invoke configured sandbox_script: %s", captured)
	}
}

func TestResolveGuestSSHUsesTunnelWhenEnabled(t *testing.T) {
	ctx := context.Background()
	hostCfg := sampleSSHHost()
	hostCfg.SSHTunnel = true
	hostCfg.SSHKnownHostsFile = "/tmp/fake-known-hosts"
	cfg := ProviderConfig{
		GuestOS:        "linux",
		TemplateName:   "ra8-debian12-base",
		TemplateSHA256: testTemplateSHA,
		UserName:       "ra8ci",
		AllowedSlots:   []string{"hv-1"},
		Hosts:          []HostConfig{hostCfg},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	topo, err := resolveProviderTopology(raw)
	if err != nil {
		t.Fatalf("resolveProviderTopology: %v", err)
	}
	fh := newFakeHost(hostCfg.Name)
	fh.vms["ra8-hv-hv-1"] = HostVM{
		Name:  "ra8-hv-hv-1",
		State: "Running",
		Notes: `{"managed_by":"ra8-ci","instance_id":"hv-1","scale_set":"ra8-firmware"}`,
	}
	fh.ipByVM["ra8-hv-hv-1"] = []string{"172.30.48.42"}
	client, err := New(cfg, topo, func(HostConfig) (HostExecutor, error) { return fh, nil }, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var gotHost, gotIP string
	var gotPort int
	closed := false
	client.openTunnel = func(_ context.Context, host HostConfig, guestIP string, guestPort int) (int, func(), error) {
		gotHost = host.Name
		gotIP = guestIP
		gotPort = guestPort
		return 49123, func() { closed = true }, nil
	}

	target, err := client.ResolveGuestSSH(ctx, "hv-1", topo.Profiles["hv-1"])
	if err != nil {
		t.Fatalf("ResolveGuestSSH: %v", err)
	}
	if target.Host != "127.0.0.1" || target.Port != 49123 || target.User != "ra8ci" {
		t.Fatalf("unexpected tunneled target: %+v", target)
	}
	if gotHost != hostCfg.Name || gotIP != "172.30.48.42" || gotPort != 22 {
		t.Fatalf("openTunnel called with (%q, %q, %d)", gotHost, gotIP, gotPort)
	}
	target.Close()
	if !closed {
		t.Fatal("expected tunnel Close callback to run")
	}
}

func TestHostSSHValidationKnownHostsTunnelAndSandbox(t *testing.T) {
	base := func() ProviderConfig {
		return ProviderConfig{
			GuestOS:        "linux",
			TemplateName:   "ra8-debian12-base",
			TemplateSHA256: testTemplateSHA,
			UserName:       "ra8ci",
			AllowedSlots:   []string{"hv-1"},
			Hosts:          []HostConfig{sampleSSHHost()},
		}
	}
	cfg := base()
	cfg.Hosts[0].SSHKnownHostsFile = "relative/known_hosts"
	if err := validateAndNormalizeConfig(&cfg); err == nil {
		t.Fatal("expected relative ssh_known_hosts_file to fail validation")
	}

	cfg2 := base()
	cfg2.Hosts[0].SandboxScript = `C:\bad\script.bat`
	if err := validateAndNormalizeConfig(&cfg2); err == nil {
		t.Fatal("expected non-.ps1 sandbox_script to fail validation")
	}

	peerCfg := base()
	peerCfg.TrustedOnly = false
	peerCfg.Hosts = []HostConfig{{
		Name:             "peer-1",
		Role:             "peer",
		Transport:        "pull_agent",
		SSHTunnel:        true,
		VSwitch:          "Default Switch",
		TemplatePath:     `D:\Hyper-V\Templates\ra8-debian12-base.vhdx`,
		VHDDir:           `D:\Hyper-V\VHDs`,
		MaxVCPUs:         4,
		MaxMemoryMB:      8192,
		MaxConcurrentVMs: 1,
	}}
	if err := validateAndNormalizeConfig(&peerCfg); err == nil {
		t.Fatal("expected ssh_tunnel on pull_agent host to fail validation")
	}
}
