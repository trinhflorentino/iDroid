// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A device tree of one node: its name.
func tinyTree() []byte {
	b := u32(1)
	b = append(b, u32(0)...)
	name := make([]byte, 32)
	copy(name, "name")
	b = append(b, name...)
	b = append(b, u32(12)...)
	return append(b, []byte("device-tree\x00")...)
}

func TestRefreshRegistry(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, registryDir)
	tree := filepath.Join(t.TempDir(), "DeviceTree.d27ap.im4p")
	if err := os.WriteFile(tree, tinyTree(), 0o644); err != nil {
		t.Fatal(err)
	}

	// A root without a device tree or an existing registry cannot be refreshed.
	if _, err := refreshRegistry(root, ""); err == nil {
		t.Fatal("refresh without a device tree succeeded")
	}

	// A root made before the stamp: made again from the tree given, which it keeps.
	if made, err := refreshRegistry(root, tree); err != nil || !made {
		t.Fatalf("first refresh: made %v, err %v", made, err)
	}
	for _, f := range []string{registryFile, registryStamp, registryTree} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}

	// Up to date: nothing to do.
	if made, err := refreshRegistry(root, ""); err != nil || made {
		t.Fatalf("second refresh: made %v, err %v", made, err)
	}

	// An older version's: made again from the kept tree.
	if err := os.WriteFile(filepath.Join(dir, registryStamp), []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if made, err := refreshRegistry(root, ""); err != nil || !made {
		t.Fatalf("stale refresh: made %v, err %v", made, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, registryStamp)); string(b) != registryVersion {
		t.Fatalf("stamp %q", b)
	}
}

func TestRefreshWithTruncatedRetainedTree(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, registryDir)
	tree := filepath.Join(t.TempDir(), "DeviceTree.d27ap.im4p")
	original := tinyTree()
	if err := os.WriteFile(tree, original, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := installRegistry(root, tree); err != nil {
		t.Fatal(err)
	}
	stamp := filepath.Join(dir, registryStamp)
	if err := os.WriteFile(stamp, []byte("2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(dir, registryTree)
	if err := os.WriteFile(kept, original[:10], 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := refreshRegistry(root, ""); err == nil {
		t.Fatal("refresh accepted a truncated retained tree")
	}
	if b, err := os.ReadFile(stamp); err != nil || string(b) != "2\n" {
		t.Fatalf("failed refresh changed the stamp: %q, %v", b, err)
	}
	if made, err := refreshRegistry(root, tree); !made || err != nil {
		t.Fatalf("fallback refresh: made %v, err %v", made, err)
	}
	if b, err := os.ReadFile(kept); err != nil || !bytes.Equal(b, original) {
		t.Fatalf("retained tree was not repaired: %v", err)
	}
	if b, err := os.ReadFile(stamp); err != nil || string(b) != registryVersion {
		t.Fatalf("stamp after fallback: %q, %v", b, err)
	}
}

func TestMigrateLegacyBatteryRegistry(t *testing.T) {
	for _, tc := range []struct {
		name, stamp string
		hasBattery  bool
		motion      []string // the motion services it has
	}{
		{name: "local IPSW without a version"},
		{name: "version 2 without a retained tree", stamp: "2\n", hasBattery: true},
		{name: "version 3 without a retained tree", stamp: "3\n", hasBattery: true},
		{name: "version 4 without a retained tree", stamp: "4\n", hasBattery: true, motion: []string{"accel", "gyro", "compass"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, registryDir)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			dt, err := parseDT(tinyTree())
			if err != nil {
				t.Fatal(err)
			}
			legacy := buildRegistry(dt, false)
			platform := legacy.children[0]
			// Registries before version 4 have no motion sensors, version 4 no device motion
			// or orientation.
			kept := platform.children[:0]
			for _, service := range platform.children {
				motion := slices.ContainsFunc(motionServices(&ids{}), func(m *regNode) bool { return m.name == service.name })
				if !motion || slices.Contains(tc.motion, service.name) {
					kept = append(kept, service)
				}
			}
			platform.children = kept
			var batteryID uint64
			for i, service := range platform.children {
				if service.class != "AppleSmartBattery" {
					continue
				}
				if tc.hasBattery {
					batteryID = service.id
					service.props.set("Serial", vStr("legacy-serial"))
				} else {
					platform.children = append(platform.children[:i], platform.children[i+1:]...)
				}
				break
			}
			path := filepath.Join(dir, registryFile)
			if err := os.WriteFile(path, serializeRegistry(nodeValue(legacy)), 0o644); err != nil {
				t.Fatal(err)
			}
			if tc.stamp != "" {
				if err := os.WriteFile(filepath.Join(dir, registryStamp), []byte(tc.stamp), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if made, err := refreshRegistry(root, ""); err != nil || !made {
				t.Fatalf("migration: made %v, err %v", made, err)
			}

			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			r := registryReader{data: b[4:]}
			migrated, err := r.value(0)
			if err != nil {
				t.Fatal(err)
			}
			_, children, _ := registryNodes(migrated)
			if !bytes.Equal(serializeRegistry(children[1]), serializeRegistry(nodeValue(legacy.children[1]))) {
				t.Fatal("migration changed the device tree")
			}
			_, services, _ := registryNodes(children[0])
			found := 0
			motion := map[value]int{}
			for _, service := range services {
				node, _, _ := registryNodes(service)
				class, _ := node.get("class")
				name, _ := node.get("name")
				motion[name]++
				if class != vStr("AppleSmartBattery") {
					continue
				}
				found++
				id, _ := node.get("id")
				props, _ := node.get("props")
				serial, _ := props.(vDict).get("Serial")
				if serial != vStr("IDROIDBATTERY001") || (tc.hasBattery && id != vNum(batteryID)) {
					t.Fatalf("unexpected battery identity: id %v, serial %v", id, serial)
				}
			}
			if found != 1 {
				t.Fatalf("found %d battery services", found)
			}
			for _, name := range []string{"accel", "gyro", "compass", "devicemotion", "orientation"} {
				if motion[vStr(name)] != 1 {
					t.Fatalf("found %d %s services", motion[vStr(name)], name)
				}
			}
			if made, err := refreshRegistry(root, ""); err != nil || made {
				t.Fatalf("second refresh: made %v, err %v", made, err)
			}
		})
	}
}

// The fuse state that lets a phone's firmware skip its activation is the phone's alone: a
// watch's tree keeps what its template has.
func TestFuseStateIsThePhonesAlone(t *testing.T) {
	tree := func(model string) *dtNode {
		return &dtNode{
			props: []dtProp{{name: "model", value: []byte(model + "\x00")}},
			children: []*dtNode{{props: []dtProp{
				{name: "name", value: []byte("chosen\x00")},
				{name: "effective-production-status-ap", value: u32(1)},
			}}},
		}
	}
	var find func(n *regNode) *regNode
	find = func(n *regNode) *regNode {
		if n.name == "chosen" {
			return n
		}
		for _, c := range n.children {
			if f := find(c); f != nil {
				return f
			}
		}
		return nil
	}
	chosen := func(model string) vDict {
		n := find(buildRegistry(tree(model), false))
		if n == nil {
			t.Fatalf("%s: no chosen", model)
		}
		return n.props
	}
	get := func(d vDict, k string) (value, bool) {
		v, i := d.get(k)
		return v, i >= 0
	}
	phone, watch := chosen("iPhone14,7"), chosen("Watch7,1")
	if v, ok := get(phone, "effective-production-status-ap"); !ok || !bytes.Equal([]byte(v.(vData)), u32(0)) {
		t.Errorf("phone: effective-production-status-ap = %v, want the demoted state", v)
	}
	if _, ok := get(phone, "certificate-production-status"); !ok {
		t.Error("phone: no certificate-production-status")
	}
	if v, ok := get(watch, "effective-production-status-ap"); !ok || !bytes.Equal([]byte(v.(vData)), u32(1)) {
		t.Errorf("watch: effective-production-status-ap = %v, want the template's", v)
	}
	if _, ok := get(watch, "certificate-production-status"); ok {
		t.Error("watch: certificate-production-status was added")
	}
	if v, ok := get(watch, "display-scale"); !ok || !bytes.Equal([]byte(v.(vData)), u32(2)) {
		t.Errorf("watch: display-scale = %v, want 2", v)
	}
	// An iPad has the phone's fuse state (SpringBoard, and an activation to be past) at @2x.
	pad := chosen("iPad14,1")
	if v, ok := get(pad, "effective-production-status-ap"); !ok || !bytes.Equal([]byte(v.(vData)), u32(0)) {
		t.Errorf("iPad: effective-production-status-ap = %v, want the demoted state", v)
	}
	if v, ok := get(pad, "display-scale"); !ok || !bytes.Equal([]byte(v.(vData)), u32(2)) {
		t.Errorf("iPad: display-scale = %v, want 2", v)
	}
	if v, ok := get(chosen("iPhone14,7"), "display-scale"); !ok || !bytes.Equal([]byte(v.(vData)), u32(3)) {
		t.Errorf("phone, after an iPad's registry: display-scale = %v, want 3", v)
	}
}

// The motion sensors' services are the phone's: nothing feeds a watch's.
func TestMotionServicesAreThePhonesAlone(t *testing.T) {
	tree := func(model string) *dtNode {
		return &dtNode{props: []dtProp{{name: "model", value: []byte(model + "\x00")}}}
	}
	var count func(n *regNode) int
	count = func(n *regNode) int {
		c := 0
		for _, m := range motionServices(&ids{}) {
			if n.name == m.name && n.class == m.class {
				c++
			}
		}
		for _, child := range n.children {
			c += count(child)
		}
		return c
	}
	want := len(motionServices(&ids{}))
	if n := count(buildRegistry(tree("iPhone14,7"), false)); n != want {
		t.Errorf("phone: %d motion services, want %d", n, want)
	}
	if n := count(buildRegistry(tree("Watch7,1"), false)); n != 0 {
		t.Errorf("watch: %d motion services, want none", n)
	}
	if n := count(buildRegistry(tree("iPad14,1"), false)); n != want {
		t.Errorf("iPad: %d motion services, want %d", n, want)
	}
}

// A panel lit from behind has its backlight's driver, with the product's range from the
// tree; one whose pixels light themselves (the phone's) has none.
func TestBacklightDriverIsTheLitPanelsAlone(t *testing.T) {
	tree := func(model string, lit bool) *dtNode {
		light := &dtNode{props: []dtProp{{name: "name", value: []byte("backlight\x00")},
			{name: "LmaxProduct", value: u32(500 << 16)}, {name: "LmidProduct", value: u32(140 << 16)},
			{name: "LminProduct", value: u32(2 << 16)}}}
		if lit {
			light.props = append(light.props, dtProp{name: "milliAmps2DACTablePart1", value: make([]byte, 512)})
		}
		return &dtNode{props: []dtProp{{name: "model", value: []byte(model + "\x00")}}, children: []*dtNode{light}}
	}
	var find func(n *regNode) *regNode
	find = func(n *regNode) *regNode {
		for _, c := range n.children {
			if c.class == "AppleARMBacklight" {
				if n.name != "backlight" {
					t.Errorf("the driver is under %q, want the tree's backlight node", n.name)
				}
				return c
			}
			if f := find(c); f != nil {
				return f
			}
		}
		return nil
	}
	if d := find(buildRegistry(tree("iPhone14,7", false), false)); d != nil {
		t.Error("phone: a backlight driver")
	}
	d := find(buildRegistry(tree("iPad14,1", true), false))
	if d == nil {
		t.Fatal("iPad: no backlight driver")
	}
	if v, _ := d.props.get("backlight-control"); v != vBool(true) {
		t.Errorf("backlight-control = %v", v)
	}
	params, _ := d.props.get("IODisplayParameters")
	nits, _ := params.(vDict).get("BrightnessMilliNits")
	for k, want := range map[string]uint64{"min": 2000, "max": 500000, "value": 140000} {
		if v, _ := nits.(vDict).get(k); v != vNum(want) {
			t.Errorf("BrightnessMilliNits %s = %v, want %d", k, v, want)
		}
	}
	cal, _ := d.props.get("backlight-calibration-parameters")
	if v, _ := cal.(vDict).get("lMaxPanel"); v != vNum(500<<16) {
		t.Errorf("lMaxPanel = %v, want 500 nits in 16.16", v)
	}
}
