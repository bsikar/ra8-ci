// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func TestProviderConfigConcurrencyValidation(t *testing.T) {
	base := map[string]any{
		"node":                "pve1",
		"pool":                "ra8-tf-lab",
		"storage":             "ra8-tf-lab",
		"bridge":              "vmbr19",
		"template_vmid":       9001,
		"template_name":       "ra8-lab-debian-template",
		"allowed_vmids":       []int{9020, 9022, 9025, 9026},
		"vm_name_prefix":      "ra8-lab-ci-",
		"ipv4_subnet":         "192.0.2.0/24",
		"ipv4_gateway":        "192.0.2.1",
		"ipv4_host_offset":    -8990,
		"user_name":           "ra8ci",
		"cores":               4,
		"memory_mb":           8192,
		"max_concurrent_vms":  3,
		"max_total_vcpus":     12,
		"max_total_memory_mb": 24576,
		"ssh_host":            "pve",
	}
	// Note: parseSubnetAndGateway requires private IPv4 /24.
	base["ipv4_subnet"] = "172.16.19.0/24"
	base["ipv4_gateway"] = "172.16.19.1"
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	topo, err := (Driver{}).ResolveConfig(raw)
	if err != nil {
		t.Fatalf("ResolveConfig valid concurrency caps: %v", err)
	}
	pcfg := topo.ProviderParsed.(*ProviderConfig)
	if pcfg.MaxConcurrentVMs != 3 || pcfg.MaxTotalVCPUs != 12 || pcfg.MaxTotalMemoryMB != 24576 {
		t.Fatalf("unexpected parsed caps: %+v", pcfg)
	}

	for field, bad := range map[string]int{
		"max_concurrent_vms":  -1,
		"max_total_vcpus":     5000,
		"max_total_memory_mb": -512,
	} {
		badCfg := make(map[string]any, len(base))
		for k, v := range base {
			badCfg[k] = v
		}
		badCfg[field] = bad
		rawBad, _ := json.Marshal(badCfg)
		if _, err := (Driver{}).ResolveConfig(rawBad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("field %s=%d: got %v, want ErrInvalid", field, bad, err)
		}
	}
}

func newConcurrencyTestClient(t *testing.T, handler http.Handler, maxVMs, maxVCPUs, maxMemMB int, allowed []int) *Client {
	t.Helper()
	caPEM, _, leafTLS := generateTestCAPair(t)
	tmp := t.TempDir()
	caFile := filepath.Join(tmp, "ca.pem")
	tokFile := filepath.Join(tmp, "token")
	if err := writePrivateBytes(caFile, caPEM); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateBytes(tokFile, []byte(testAPITokenValue)); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{leafTLS},
		MinVersion:   tls.VersionTLS13,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	c, err := New(Config{
		Endpoint:         srv.URL,
		CAFile:           caFile,
		TokenFile:        tokFile,
		Node:             testNode,
		Pool:             testPool,
		Storage:          testStorage,
		VMNamePrefix:     "ra8-lab-ci-",
		AllowedVMIDs:     allowed,
		TemplateVMIDs:    []int{testTemplateVMID},
		Bridges:          []string{testBridge},
		RequestTimeout:   2 * time.Second,
		OperationTimeout: 10 * time.Second,
		TaskPollInterval: 5 * time.Millisecond,
		MaxConcurrentVMs: maxVMs,
		MaxTotalVCPUs:    maxVCPUs,
		MaxTotalMemoryMB: maxMemMB,
		DefaultCores:     4,
		DefaultMemoryMB:  8192,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

func TestClientAvailableSlotsRespectsPoolVMsVCPUsAndMemory(t *testing.T) {
	// Pool has: template 9001 (ignored), 2 active emulator VMs (9023, 9024 @ 4 vCPU / 8 GiB each),
	// plus an unrelated control-plane VM in another pool (ignored).
	resources := []map[string]any{
		{"vmid": 9001, "type": "qemu", "node": testNode, "name": testTemplateName, "pool": testPool, "status": "stopped", "template": 1, "maxcpu": 4, "maxmem": int64(8192) * 1024 * 1024},
		{"vmid": 9023, "type": "qemu", "node": testNode, "name": "ra8-lab-ci-9023", "pool": testPool, "status": "running", "template": 0, "maxcpu": 4, "maxmem": int64(8192) * 1024 * 1024},
		{"vmid": 9024, "type": "qemu", "node": testNode, "name": "ra8-lab-ci-9024", "pool": testPool, "status": "running", "template": 0, "maxcpu": 4, "maxmem": int64(8192) * 1024 * 1024},
		{"vmid": 200, "type": "qemu", "node": testNode, "name": "plane", "pool": "other-pool", "status": "running", "template": 0, "maxcpu": 8, "maxmem": int64(16384) * 1024 * 1024},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/cluster/resources", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONEnvelope(w, http.StatusOK, resources)
	})

	// 4 free allowed VMIDs, max_concurrent_vms=3 -> only 1 slot left (3 - 2 active in pool).
	c := newConcurrencyTestClient(t, mux, 3, 0, 0, []int{9020, 9022, 9025, 9026})
	got, err := c.AvailableSlots(context.Background())
	if err != nil || got != 1 {
		t.Fatalf("AvailableSlots(maxVMs=3) = (%d, %v), want (1, nil)", got, err)
	}

	// vCPU cap: 12 max_total_vcpus - 8 active = 4 remaining -> 1 VM (4 cores each).
	cVCPU := newConcurrencyTestClient(t, mux, 0, 12, 0, []int{9020, 9022, 9025, 9026})
	got, err = cVCPU.AvailableSlots(context.Background())
	if err != nil || got != 1 {
		t.Fatalf("AvailableSlots(maxVCPUs=12) = (%d, %v), want (1, nil)", got, err)
	}

	// Memory cap: 20 GiB max - 16 GiB active = 4 GiB remaining -> 0 VMs (need 8 GiB).
	cMem := newConcurrencyTestClient(t, mux, 0, 0, 20480, []int{9020, 9022, 9025, 9026})
	got, err = cMem.AvailableSlots(context.Background())
	if err != nil || got != 0 {
		t.Fatalf("AvailableSlots(maxMem=20480) = (%d, %v), want (0, nil)", got, err)
	}
}

func TestClientCloneEnforcesConcurrencyCapsUnderRace(t *testing.T) {
	var mu sync.Mutex
	cloneCalls := 0
	cloned := make(map[int]string)

	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/cluster/resources", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		res := []map[string]any{
			{"vmid": 9001, "type": "qemu", "node": testNode, "name": testTemplateName, "pool": testPool, "status": "stopped", "template": 1, "maxcpu": 4, "maxmem": int64(8192) * 1024 * 1024},
			{"vmid": 9023, "type": "qemu", "node": testNode, "name": "ra8-lab-ci-9023", "pool": testPool, "status": "running", "template": 0, "maxcpu": 4, "maxmem": int64(8192) * 1024 * 1024},
		}
		for vmid, name := range cloned {
			res = append(res, map[string]any{
				"vmid": vmid, "type": "qemu", "node": testNode, "name": name, "pool": testPool, "status": "stopped", "template": 0, "maxcpu": 4, "maxmem": int64(8192) * 1024 * 1024,
			})
		}
		mu.Unlock()
		writeJSONEnvelope(w, http.StatusOK, res)
	})
	mux.HandleFunc("/api2/json/nodes/"+testNode+"/qemu/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/9001/config") {
			writeJSONEnvelope(w, http.StatusOK, map[string]any{
				"name": testTemplateName, "digest": testDigest, "template": 1,
				"scsi0": testStorage + ":base-9001-disk-0", "net0": "virtio=AA:BB:CC:DD:EE:FF,bridge=" + testBridge,
			})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/9001/clone") && r.Method == http.MethodPost {
			_ = r.ParseForm()
			newID, _ := strconv.Atoi(r.FormValue("newid"))
			name := r.FormValue("name")
			time.Sleep(25 * time.Millisecond)
			mu.Lock()
			cloneCalls++
			cloned[newID] = name
			mu.Unlock()
			upid := "UPID:" + testNode + ":00000001:00000001:00000001:qmclone:" + strconv.Itoa(newID) + ":ci@pve:"
			writeJSONEnvelope(w, http.StatusOK, upid)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/config") {
			parts := strings.Split(r.URL.Path, "/")
			vmidStr := parts[len(parts)-2]
			vmid, _ := strconv.Atoi(vmidStr)
			id := testIdentity()
			id.InstanceID = vmidStr
			id.Name = "ra8-lab-ci-" + vmidStr
			writeJSONEnvelope(w, http.StatusOK, map[string]any{
				"name": "ra8-lab-ci-" + strconv.Itoa(vmid), "digest": testDigest, "description": identityMarker(id),
				"scsi0": testStorage + ":vm-" + vmidStr + "-disk-0", "net0": "virtio=AA:BB:CC:DD:EE:FF,bridge=" + testBridge,
			})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/status/current") {
			parts := strings.Split(r.URL.Path, "/")
			vmid, _ := strconv.Atoi(parts[len(parts)-3])
			writeJSONEnvelope(w, http.StatusOK, map[string]any{"vmid": vmid, "status": "stopped"})
			return
		}
		writeJSONEnvelope(w, http.StatusNotFound, nil)
	})
	mux.HandleFunc("/api2/json/nodes/"+testNode+"/tasks/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.URL.Path, "/")
		upid := parts[len(parts)-2]
		upidParts := strings.Split(upid, ":")
		writeJSONEnvelope(w, http.StatusOK, map[string]any{
			"upid": upid, "node": testNode, "id": upidParts[6], "type": "qmclone", "status": "stopped", "exitstatus": "OK",
		})
	})

	// 1 VM (9023) is already active in pool, max_concurrent_vms=2 -> only 1 of 2 concurrent clones may proceed!
	c := newConcurrencyTestClient(t, mux, 2, 8, 16384, []int{9020, 9022})

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, vmid := range []string{"9020", "9022"} {
		wg.Add(1)
		go func(idx int, slot string) {
			defer wg.Done()
			id := testIdentity()
			id.InstanceID = slot
			id.Name = "ra8-lab-ci-" + slot
			_, errs[idx] = c.Clone(context.Background(), Action{ID: testCreateOpID}, CloneSpec{
				Target: id, TemplateID: testTemplateID, TemplateName: testTemplateName, TemplateDigest: testDigest,
			})
		}(i, vmid)
	}
	wg.Wait()

	okCount, capCount := 0, 0
	for _, err := range errs {
		if err == nil {
			okCount++
		} else if errors.Is(err, ErrUnavailable) {
			capCount++
		} else {
			t.Fatalf("unexpected clone error: %v", err)
		}
	}
	if okCount != 1 || capCount != 1 {
		t.Fatalf("concurrent clone outcomes: ok=%d cap=%d, want 1 and 1", okCount, capCount)
	}
	if cloneCalls != 1 {
		t.Fatalf("cloneCalls=%d, want 1", cloneCalls)
	}
}

func TestDriverNewControllerWiresRuntimeStateAvailableSlots(t *testing.T) {
	caPEM, _, leafTLS := generateTestCAPair(t)
	tmp := t.TempDir()
	caFile := filepath.Join(tmp, "ca.pem")
	tokFile := filepath.Join(tmp, "token")
	if err := writePrivateBytes(caFile, caPEM); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateBytes(tokFile, []byte(testAPITokenValue)); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/cluster/resources", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONEnvelope(w, http.StatusOK, []map[string]any{})
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leafTLS}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	raw := `{"node":"pve1","pool":"ra8-tf-lab","storage":"ra8-tf-lab","bridge":"vmbr19","template_vmid":9001,"template_name":"ra8-lab-debian-template","allowed_vmids":[9020,9022,9025],"vm_name_prefix":"ra8-lab-ci-","ipv4_subnet":"172.16.19.0/24","ipv4_gateway":"172.16.19.1","ipv4_host_offset":-8990,"user_name":"ra8ci","cores":4,"memory_mb":8192,"max_concurrent_vms":2,"ssh_host":"pve"}`
	topo, err := (Driver{}).ResolveConfig(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}
	state := &proxmoxRuntimeState{}
	rt := labsupply.Runtime{
		Endpoint:        srv.URL,
		CAFile:          caFile,
		TokenFile:       tokFile,
		ProviderRuntime: state,
		AvailableSlots: func(callCtx context.Context) (int, error) {
			return state.getClient().AvailableSlots(callCtx)
		},
	}
	if _, err := (Driver{}).NewController(context.Background(), rt, topo); err != nil {
		t.Fatalf("NewController: %v", err)
	}
	avail, err := rt.AvailableSlots(context.Background())
	if err != nil || avail != 2 {
		t.Fatalf("AvailableSlots() = (%d, %v), want (2, nil)", avail, err)
	}
}
