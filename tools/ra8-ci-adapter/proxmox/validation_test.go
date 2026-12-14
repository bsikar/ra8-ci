// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func TestCheckAttachedVolumesAndDisks(t *testing.T) {
	rawStr := func(s string) json.RawMessage {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	t.Run("attached volumes", func(t *testing.T) {
		okCfg := map[string]json.RawMessage{
			"ide2":     rawStr("none,media=cdrom"),
			"efidisk0": rawStr("ra8-tf-lab:vm-9020-disk-1,size=4M"),
			"unused0":  rawStr(""),
			"net0":     rawStr("virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr19"),
		}
		if err := checkAttachedVolumes(okCfg, "ra8-tf-lab", "reservation"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		for _, key := range []string{"ide0", "efidisk0", "tpmstate0", "unused1"} {
			bad := map[string]json.RawMessage{key: rawStr("other-store:disk-1")}
			if err := checkAttachedVolumes(bad, "ra8-tf-lab", "template"); !errors.Is(err, ErrConflict) {
				t.Fatalf("%s error = %v, want ErrConflict", key, err)
			}
		}
		if err := checkAttachedVolumes(map[string]json.RawMessage{"ide0": json.RawMessage(`123`)}, "ra8-tf-lab", "reservation"); !errors.Is(err, ErrProtocol) {
			t.Fatalf("non-string ide0 did not yield ErrProtocol")
		}
	})

	t.Run("disks and diskVolumeStorage", func(t *testing.T) {
		if store, ok := diskVolumeStorage("none,media=cdrom"); ok || store != "" {
			t.Fatalf("unexpected diskVolumeStorage(none) = %q, %v", store, ok)
		}
		if store, ok := diskVolumeStorage("bare-volume"); !ok || store != "" {
			t.Fatalf("unexpected diskVolumeStorage(bare) = %q, %v", store, ok)
		}
		if store, ok := diskVolumeStorage("ra8-tf-lab:vm-9020-disk-0,size=32G"); !ok || store != "ra8-tf-lab" {
			t.Fatalf("unexpected diskVolumeStorage(valid) = %q, %v", store, ok)
		}
		if err := checkDisks(map[string]json.RawMessage{"scsi0": rawStr("none")}, "ra8-tf-lab", "reservation"); !errors.Is(err, ErrConflict) {
			t.Fatalf("empty drive only did not return ErrConflict")
		}
		if err := checkDisks(map[string]json.RawMessage{
			"scsi0":   rawStr("ra8-tf-lab:vm-9020-disk-0"),
			"virtio0": rawStr("none"),
		}, "ra8-tf-lab", "reservation"); err != nil {
			t.Fatalf("valid disk rejected: %v", err)
		}
		if err := checkDisks(map[string]json.RawMessage{
			"scsi0": rawStr("ra8-tf-lab:vm-9020-disk-0"),
			"sata0": rawStr("local-lvm:vm-9020-disk-1"),
		}, "ra8-tf-lab", "reservation"); !errors.Is(err, ErrConflict) {
			t.Fatalf("unreviewed second disk was accepted: %v", err)
		}
		if err := checkDisks(map[string]json.RawMessage{"scsi0": json.RawMessage(`42`)}, "ra8-tf-lab", "reservation"); !errors.Is(err, ErrProtocol) {
			t.Fatalf("non-string disk did not return ErrProtocol")
		}
	})
}

func TestConfigIDsTimeoutsAndEvidenceFreshness(t *testing.T) {
	allowed := map[int]struct{}{9020: {}, 9022: {}}
	templates := map[int]struct{}{9001: {}}
	if err := checkDisjointIDs(allowed, templates); err != nil {
		t.Fatalf("disjoint IDs rejected: %v", err)
	}
	if err := checkDisjointIDs(allowed, map[int]struct{}{9022: {}, 9020: {}}); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "9020, 9022") {
		t.Fatalf("overlapping IDs error = %v", err)
	}

	if err := checkTimeoutsFitTogether(15*time.Second, 5*time.Minute, 500*time.Millisecond); err != nil {
		t.Fatalf("valid timeouts rejected: %v", err)
	}
	if err := checkTimeoutsFitTogether(15*time.Second, 10*time.Second, 500*time.Millisecond); !errors.Is(err, ErrInvalid) {
		t.Fatalf("operation < request was accepted")
	}
	if err := checkTimeoutsFitTogether(time.Second, 5*time.Second, 6*time.Second); !errors.Is(err, ErrInvalid) {
		t.Fatalf("poll > operation was accepted")
	}

	now := time.Unix(1_700_000_000, 0).UTC()
	for _, tc := range []struct {
		name string
		at   time.Time
		ok   bool
	}{
		{"zero", time.Time{}, false},
		{"too far in future", now.Add(2 * time.Second), false},
		{"within skew", now.Add(500 * time.Millisecond), true},
		{"exact freshness boundary", now.Add(-10 * time.Second), true},
		{"expired", now.Add(-10*time.Second - time.Millisecond), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proof := IdleProof{InstanceID: "9020", ObservedAt: tc.at}
			if got := idleProofIsFresh(proof, now); got != tc.ok {
				t.Fatalf("idleProofIsFresh = %v, want %v", got, tc.ok)
			}
			err := checkIdleProofStillFresh(proof, now)
			if tc.ok && err != nil {
				t.Fatalf("checkIdleProofStillFresh unexpected error: %v", err)
			}
			if !tc.ok && (!errors.Is(err, ErrInvalid) || !errors.Is(err, ErrEvidenceStale)) {
				t.Fatalf("checkIdleProofStillFresh error = %v, want ErrInvalid+ErrEvidenceStale", err)
			}
		})
	}
}

func TestHostDevicesListedStatusVMIDAndPersonalNetwork(t *testing.T) {
	rawStr := func(s string) json.RawMessage {
		b, _ := json.Marshal(s)
		return b
	}
	okCfg := map[string]json.RawMessage{
		"usb0":    rawStr("spice,usb3=1"),
		"serial0": rawStr("socket,wait=off"),
		"args":    rawStr("   "),
	}
	if err := checkNoHostDevices(okCfg, "reservation"); err != nil {
		t.Fatalf("safe virtual devices rejected: %v", err)
	}
	for _, bad := range []map[string]json.RawMessage{
		{"hostpci0": rawStr("0000:01:00.0")},
		{"parallel0": rawStr("/dev/parport0")},
		{"args": rawStr("-netdev user")},
		{"usb0": rawStr("host=046d:c52b")},
		{"serial0": rawStr("/dev/ttyS0")},
	} {
		if err := checkNoHostDevices(bad, "reservation"); !errors.Is(err, ErrConflict) {
			t.Fatalf("unsafe host device %v gave %v, want ErrConflict", bad, err)
		}
	}
	for _, badJSON := range []map[string]json.RawMessage{
		{"args": json.RawMessage(`9`)},
		{"usb0": json.RawMessage(`9`)},
		{"serial0": json.RawMessage(`9`)},
	} {
		if err := checkNoHostDevices(badJSON, "reservation"); !errors.Is(err, ErrProtocol) {
			t.Fatalf("malformed device %v gave %v, want ErrProtocol", badJSON, err)
		}
	}

	for _, status := range []string{"", "running", "stopped"} {
		if err := checkListedStatus(resource{VMID: 9020, Status: status}); err != nil {
			t.Fatalf("status %q rejected: %v", status, err)
		}
	}
	for _, bad := range []string{"paused", "unknown", "suspended"} {
		if err := checkListedStatus(resource{VMID: 9020, Status: bad}); !errors.Is(err, ErrProtocol) {
			t.Fatalf("status %q returned %v, want ErrProtocol", bad, err)
		}
	}

	if LifecycleVMIDAllowed(9019) || !LifecycleVMIDAllowed(9020) || !LifecycleVMIDAllowed(9039) || LifecycleVMIDAllowed(9040) {
		t.Fatal("unexpected LifecycleVMIDAllowed bounds")
	}

	for _, host := range []string{
		"pve.tailnet.ts.net", "PVE.Tailnet.TS.NET.", "100.64.1.2", "::ffff:100.64.1.2", "fd7a:115c:a1e0::1",
	} {
		if !isPersonalNetworkHost(host) {
			t.Fatalf("personal network host %q was not refused", host)
		}
	}
	for _, host := range []string{"127.0.0.1", "10.250.19.1", "pve1.lab.internal", "not-an-ip"} {
		if isPersonalNetworkHost(host) {
			t.Fatalf("lab host %q was misclassified as personal", host)
		}
	}
}

func TestTaskIDTokenBridgesAndJSONFieldHelpers(t *testing.T) {
	for kind, want := range map[string]string{
		"clone": "qmclone", "start": "qmstart", "stop": "qmstop", "destroy": "qmdestroy",
	} {
		if got := taskTypeFor(kind); got != want {
			t.Fatalf("taskTypeFor(%q) = %q, want %q", kind, got, want)
		}
	}
	if taskTypeFor("migrate") != "" {
		t.Fatal("unknown task type accepted")
	}

	upid := "UPID:pve1:00001234:000ABCDE:65600000:qmstart:9020:root@pam:"
	parsed, err := parseTaskID(upid, "pve1", "start")
	if err != nil || parsed.Node != "pve1" || parsed.Type != "qmstart" || parsed.Guest != "9020" {
		t.Fatalf("valid UPID failed: %+v, err=%v", parsed, err)
	}
	for _, bad := range []struct{ upid, node, kind string }{
		{upid, "pve1", "unknown"},
		{"not-a-upid", "pve1", "start"},
		{"UPID:pve1:1:2", "pve1", "start"},
		{"UPID:pve1::000ABCDE:65600000:qmstart:9020:root@pam:", "pve1", "start"},
		{"UPID:pve2:00001234:000ABCDE:65600000:qmstart:9020:root@pam:", "pve1", "start"},
		{"UPID:pve1:00001234:000ABCDE:65600000:qmstop:9020:root@pam:", "pve1", "start"},
		{"UPID:pve1:00001234:000ABCDE:65600000:qmstart:99:root@pam:", "pve1", "start"},
	} {
		if _, err := parseTaskID(bad.upid, bad.node, bad.kind); !errors.Is(err, ErrInvalid) {
			t.Fatalf("parseTaskID(%+v) = %v, want ErrInvalid", bad, err)
		}
	}

	if ids, err := checkedIDs([]int{9001, 9020}); err != nil || len(ids) != 2 {
		t.Fatalf("checkedIDs valid failed: %v", err)
	}
	for _, bad := range [][]int{{8999}, {1000000000}, {9020, 9020}} {
		if _, err := checkedIDs(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("checkedIDs(%v) accepted", bad)
		}
	}

	if br, err := checkedBridges([]string{"vmbr19"}); err != nil || len(br) != 1 {
		t.Fatalf("checkedBridges valid failed: %v", err)
	}
	for _, bad := range [][]string{nil, {"vmbr0"}, {"eth0"}, {"vmbr19", "vmbr19"}} {
		if _, err := checkedBridges(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("checkedBridges(%v) accepted", bad)
		}
	}

	dir := t.TempDir()
	tokPath := filepath.Join(dir, "token")
	const validToken = "ci@pve!runner=01234567-89ab-cdef-0123-456789abcdef"
	if err := writePrivateBytes(tokPath, []byte(validToken+"\n")); err != nil {
		t.Fatal(err)
	}
	if got, err := loadToken(tokPath, ""); err != nil || got != validToken {
		t.Fatalf("loadToken(file) = %q, %v", got, err)
	}
	if err := os.Chmod(tokPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadToken(tokPath, ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("world-readable token file accepted")
	}
	if _, err := loadToken("", "WRONG_ENV"); !errors.Is(err, ErrInvalid) {
		t.Fatal("wrong token env accepted")
	}
	t.Setenv("RA8_CI_PROXMOX_API_TOKEN", validToken)
	if got, err := loadToken("", "RA8_CI_PROXMOX_API_TOKEN"); err != nil || got != validToken {
		t.Fatalf("loadToken(env) = %q, %v", got, err)
	}
	t.Setenv("RA8_CI_PROXMOX_API_TOKEN", "bad-token")
	if _, err := loadToken("", "RA8_CI_PROXMOX_API_TOKEN"); !errors.Is(err, ErrInvalid) {
		t.Fatal("malformed env token accepted")
	}

	if vmPath("pve1", 9020) != "/nodes/pve1/qemu/9020" {
		t.Fatalf("unexpected vmPath: %s", vmPath("pve1", 9020))
	}
	if br, ok := bridgeOf("virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr19,firewall=1"); !ok || br != "vmbr19" {
		t.Fatalf("bridgeOf failed: %q, %v", br, ok)
	}
	if _, ok := bridgeOf("virtio=AA:BB:CC:DD:EE:FF,firewall=1"); ok {
		t.Fatal("bridgeOf succeeded without bridge=")
	}
	if s, err := optionalStringField(map[string]json.RawMessage{}, "lock"); err != nil || s != "" {
		t.Fatalf("optionalStringField missing = %q, %v", s, err)
	}
	if _, err := stringField(map[string]json.RawMessage{}, "name"); !errors.Is(err, ErrProtocol) {
		t.Fatal("missing required stringField did not return ErrProtocol")
	}
	if v, err := flagRaw(nil); err != nil || v {
		t.Fatalf("empty flagRaw = %v, %v", v, err)
	}
	if v, err := flagRaw(json.RawMessage(`"1"`)); err != nil || !v {
		t.Fatalf("string 1 flagRaw = %v, %v", v, err)
	}
	if _, err := flagRaw(json.RawMessage(`"maybe"`)); !errors.Is(err, ErrProtocol) {
		t.Fatal("invalid flagRaw accepted")
	}
	if err := validateAction(Action{ID: "bad"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("bad action ID accepted")
	}
	var unknown *UnknownOutcomeError
	if err := validateAction(Action{ID: "11111111-1111-1111-1111-111111111111", PriorRequestIssued: true}); !errors.As(err, &unknown) {
		t.Fatalf("prior request action error = %v", err)
	}
	id := Identity{ReservationID: "11111111-1111-1111-1111-111111111111", CreationOperationID: "22222222-2222-2222-2222-222222222222"}
	if got := identityMarker(id); got != "RA8_CI_RESERVATION=11111111-1111-1111-1111-111111111111;RA8_CI_OPERATION=22222222-2222-2222-2222-222222222222" {
		t.Fatalf("unexpected marker without RunID: %q", got)
	}
	id.RunID = "0123456789abcdef"
	if got := identityMarker(id); !strings.HasSuffix(got, ";RA8_LAB_RUN=0123456789abcdef") {
		t.Fatalf("unexpected marker with RunID: %q", got)
	}
}

func generateTestCAPair(t *testing.T) (caPEM []byte, caCert *x509.Certificate, leafTLS tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ra8-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"127.0.0.1"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	leafTLS, err = tls.X509KeyPair(leafPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return caPEM, caCert, leafTLS
}

func TestSpecGatherAndHelpers(t *testing.T) {
	caPEM, caCert, leafTLS := generateTestCAPair(t)
	tmp := t.TempDir()

	caFile := filepath.Join(tmp, "ca.pem")
	leafCertFile := filepath.Join(tmp, "leaf.pem")
	leafKeyFile := filepath.Join(tmp, "leaf-key.pem")
	if err := writePrivateBytes(caFile, caPEM); err != nil {
		t.Fatal(err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafTLS.Certificate[0]})
	keyDER, err := x509.MarshalECPrivateKey(leafTLS.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := writePrivateBytes(leafCertFile, leafPEM); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateBytes(leafKeyFile, keyPEM); err != nil {
		t.Fatal(err)
	}

	port, err := reserveLoopbackPort()
	if err != nil || port <= 0 {
		t.Fatalf("reserveLoopbackPort = %d, %v", port, err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	ctxCancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := verifyLoopbackProxyTLS(ctxCancelled, port, roots); err == nil {
		t.Fatal("verifyLoopbackProxyTLS succeeded on cancelled ctx")
	}

	fakeBin := filepath.Join(tmp, "bin")
	repo := filepath.Join(tmp, "repo")
	runtimeDir := filepath.Join(tmp, "runtime")
	for _, d := range []string{
		fakeBin,
		filepath.Join(repo, "infra", "terraform"),
		filepath.Join(repo, "scripts", "dev"),
		runtimeDir,
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	sshScript := fmt.Sprintf(`#!/bin/sh
case "$*" in
  *"/etc/pve/pve-root-ca.pem"*) cat %q ;;
  *"/etc/pve/local/pve-ssl.pem"*) cat %q ;;
  *) exit 1 ;;
esac
`, caFile, leafCertFile)
	if err := os.WriteFile(filepath.Join(fakeBin, "ssh"), []byte(sshScript), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+":"+os.Getenv("PATH"))

	const validToken = "ci@pve!runner=01234567-89ab-cdef-0123-456789abcdef"
	wrapper := fmt.Sprintf(`#!/bin/sh
set -eu
[ "$1" = "--write-proxmox-token" ]
umask 077
printf '%%s\n' %q > "$2"
`, validToken)
	wrapperPath := filepath.Join(repo, "infra", "terraform", "run-with-openbao.sh")
	if err := os.WriteFile(wrapperPath, []byte(wrapper), 0o700); err != nil {
		t.Fatal(err)
	}

	proxyPy := fmt.Sprintf(`import ssl, socket, sys, time
port = int(sys.argv[sys.argv.index("--port") + 1])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(%q, %q)
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(4)
with ctx.wrap_socket(srv, server_side=True) as tls_srv:
    while True:
        conn, _ = tls_srv.accept()
        conn.close()
`, leafCertFile, leafKeyFile)
	if err := os.WriteFile(filepath.Join(repo, "scripts", "dev", "ssh_loopback_proxy.py"), []byte(proxyPy), 0o600); err != nil {
		t.Fatal(err)
	}

	drv := Driver{}
	topology, err := drv.ResolveConfig([]byte(`{
		"node": "pve1", "pool": "ra8-tf-lab", "storage": "ra8-tf-lab", "bridge": "vmbr19",
		"template_vmid": 9001, "template_name": "ra8-lab-debian-template",
		"allowed_vmids": [9020], "vm_name_prefix": "ra8-lab-ci-",
		"ipv4_subnet": "10.250.19.0/24", "ipv4_gateway": "10.250.19.1", "ipv4_host_offset": -8990,
		"user_name": "ra8ci", "ssh_host": "pve"
	}`))
	if err != nil {
		t.Fatalf("ResolveConfig failed: %v", err)
	}
	rt, cleanup, err := drv.Gather(context.Background(), labsupply.GatherInput{
		RepositoryRoot:   repo,
		WrapperHome:      tmp,
		RuntimeDirectory: runtimeDir,
	}, topology)
	if err != nil {
		t.Fatalf("Gather failed: %v", err)
	}
	defer cleanup()
	if !strings.HasPrefix(rt.Endpoint, "https://127.0.0.1:") || rt.CAFile == "" || rt.TokenFile == "" {
		t.Fatalf("unexpected gathered runtime: %+v", rt)
	}
	if _, err := drv.NewController(context.Background(), rt, topology); err != nil {
		t.Fatalf("NewController with gathered runtime failed: %v", err)
	}

	if err := writePrivateBytes(caFile, []byte("not pem")); err != nil {
		t.Fatal(err)
	}
	badSSH := fmt.Sprintf("#!/bin/sh\ncat %q\n", caFile)
	if err := os.WriteFile(filepath.Join(fakeBin, "ssh"), []byte(badSSH), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := readProxmoxCertificate(context.Background(), "pve", "/etc/pve/pve-root-ca.pem"); err == nil {
		t.Fatal("non-PEM certificate accepted")
	}

	if err := os.WriteFile(wrapperPath, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := writeProxmoxTokenFile(context.Background(), wrapperPath, tmp, runtimeDir); err == nil {
		t.Fatal("failing token wrapper accepted")
	}
}

func TestProxmoxAllowedGuestOSGuard(t *testing.T) {
	base := `{
		"node": "pve1", "pool": "ra8-tf-lab", "storage": "ra8-tf-lab", "bridge": "vmbr19",
		"template_vmid": 9001, "template_name": "ra8-lab-debian-template",
		"allowed_vmids": [9020], "vm_name_prefix": "ra8-lab-ci-",
		"ipv4_subnet": "10.250.19.0/24", "ipv4_gateway": "10.250.19.1", "ipv4_host_offset": -8990,
		"user_name": "ra8ci", "ssh_host": "pve", "guest_os": "windows", "allowed_guest_os": ["linux"]
	}`
	if _, err := (Driver{}).ResolveConfig([]byte(base)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("disallowed proxmox guest_os error = %v, want ErrInvalid", err)
	}
	valid := strings.Replace(base, `"guest_os": "windows"`, `"guest_os": "linux"`, 1)
	if _, err := (Driver{}).ResolveConfig([]byte(valid)); err != nil {
		t.Fatalf("matching proxmox allowed_guest_os failed: %v", err)
	}
}
