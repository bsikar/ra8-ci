// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"testing"
)

func TestProxmoxParsersAndPersonalNetworkBoundaries(t *testing.T) {
	validUPID := "UPID:pve1:00001234:00005678:676A0000:qmclone:9020:ci@pve!tok:"
	parsed, err := parseTaskID(validUPID, "pve1", "clone")
	if err != nil || parsed.Node != "pve1" || parsed.Type != "qmclone" || parsed.Guest != "9020" {
		t.Fatalf("parseTaskID valid = (%+v, %v)", parsed, err)
	}
	if _, err := parseTaskID(validUPID, "pve1", "bogus"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("parseTaskID bogus kind = %v, want ErrInvalid", err)
	}
	if _, err := parseTaskID(validUPID, "other", "clone"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("parseTaskID wrong node = %v, want ErrInvalid", err)
	}
	if _, err := parseTaskID(validUPID, "pve1", "start"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("parseTaskID wrong op = %v, want ErrInvalid", err)
	}

	cgnat := net.IPv4(100, 64, 1, 2).String()
	for _, personal := range []string{
		"node.example.ts.net",
		"node.example.ts.net.",
		cgnat,
		"::ffff:" + cgnat,
		"fd7a:115c:a1e0::1",
	} {
		if !isPersonalNetworkHost(personal) {
			t.Fatalf("isPersonalNetworkHost(%q) = false, want true", personal)
		}
	}
	if isPersonalNetworkHost("198.51.100.10") || isPersonalNetworkHost("pve.internal.example") {
		t.Fatal("non-personal host flagged as personal network")
	}

	if err := checkListedStatus(resource{VMID: 9020, Status: "paused"}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("checkListedStatus paused = %v, want ErrProtocol", err)
	}
	if err := checkListedStatus(resource{VMID: 9020, Status: "running"}); err != nil {
		t.Fatalf("checkListedStatus running = %v", err)
	}
}

func TestProxmoxConcurrentReadsAndCancellation(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api2/json/cluster/resources":
			_, _ = w.Write([]byte(`{"data":[{"vmid":9020,"node":"pve1","pool":"ra8-tf-lab","type":"qemu","status":"running","name":"ra8-lab-ci-9020","maxcpu":4,"maxmem":8589934592}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"data":null}`))
		}
	})
	c := newConcurrencyTestClient(t, handler, 3, 12, 24576, []int{9020, 9022, 9025})

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.List(cancelled); err == nil {
		t.Fatal("expected error on canceled context List")
	}

	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if _, err := c.AvailableSlots(ctx); err != nil {
				t.Errorf("goroutine %d AvailableSlots: %v", idx, err)
			}
			if _, err := c.OccupiedInstances(ctx); err != nil {
				t.Errorf("goroutine %d OccupiedInstances: %v", idx, err)
			}
			if _, err := c.List(ctx); err != nil {
				t.Errorf("goroutine %d List: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()
}

func FuzzProxmoxTaskIDAndDiskParsers(f *testing.F) {
	f.Add("UPID:pve1:00001234:00005678:676A0000:qmclone:9020:ci@pve!tok:", "pve1", "clone", "ra8-tf-lab:vm-9020-disk-0,size=32G", "node.ts.net")
	f.Add("UPID:pve1::00005678:676A0000:qmstart:99:ci@pve:", "pve1", "start", "none,media=cdrom", "::ffff:198.51.100.1")
	f.Add("", "", "", "local-lvm", "fd7a:115c:a1e0::5")

	f.Fuzz(func(t *testing.T, upid, node, kind, diskVal, host string) {
		_, _ = parseTaskID(upid, node, kind)
		storage, refs := diskVolumeStorage(diskVal)
		if !refs && storage != "" {
			t.Fatalf("diskVolumeStorage(%q) returned storage %q with refs=false", diskVal, storage)
		}
		_ = isPersonalNetworkHost(host)
		_ = firstSetting(diskVal)
		_ = checkListedStatus(resource{VMID: 9020, Status: kind})
		raw, _ := json.Marshal(diskVal)
		_ = checkDisks(map[string]json.RawMessage{"scsi0": raw}, "ra8-tf-lab", fmt.Sprintf("vm %d", 9020))
	})
}

func FuzzResolveConfigProxmox(f *testing.F) {
	f.Add(`{}`)
	f.Add(`{"node":"pve1","allowed_vmids":[9020]}`)
	f.Add(`not-json`)
	f.Add(`{"node":"pve1"} trailing`)

	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = (Driver{}).ResolveConfig(json.RawMessage(raw))
	})
}
