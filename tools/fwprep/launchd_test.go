// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/blacktop/go-plist"
)

func TestEnsureOwnJobs(t *testing.T) {
	root := t.TempDir()
	xpc := filepath.Join(root, "System/Library/xpc")
	if err := os.MkdirAll(xpc, 0o755); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(xpc, "launchd.plist")
	firmware := map[string]any{"Label": "com.apple.lsd", "Program": "/usr/libexec/lsd"}
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{
		"/System/Library/LaunchDaemons/com.apple.lsd.plist": firmware}}); err != nil {
		t.Fatal(err)
	}
	if err := ensureOwnJobs(root); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	lds := doc["LaunchDaemons"].(map[string]any)
	if !reflect.DeepEqual(lds[installerJobKey], installerJob()) {
		t.Errorf("installer job = %#v", lds[installerJobKey])
	}
	if !reflect.DeepEqual(lds["/System/Library/LaunchDaemons/com.apple.lsd.plist"], firmware) {
		t.Errorf("firmware job changed: %#v", lds["/System/Library/LaunchDaemons/com.apple.lsd.plist"])
	}

	// Once there, the cache is left as it is.
	st, _ := os.Stat(cache)
	if err := os.Chtimes(cache, st.ModTime().Add(-3600e9), st.ModTime().Add(-3600e9)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(cache)
	if err := ensureOwnJobs(root); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(cache)
	if !after.ModTime().Equal(before.ModTime()) {
		t.Error("the cache was written again")
	}
}

func TestEnsureOwnJobsNoCache(t *testing.T) {
	if err := ensureOwnJobs(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func TestDNSJob(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "System/Library/xpc/launchd.plist")
	daemon := filepath.Join(root, "usr/libexec/idroid-dns")
	for _, file := range []string{cache, daemon} {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const service = "com.apple.dnssd.service"
	const control = "com.apple.mDNSResponder.control"
	mdns := map[string]any{"MachServices": map[string]any{service: true, control: true}}
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{mdnsJobKey: mdns}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(daemon, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, installed := range []bool{true, true, false} {
		if !installed {
			if err := os.Remove(daemon); err != nil {
				t.Fatal(err)
			}
		}
		if err := ensureOwnJobs(root); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(cache)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if _, err := plist.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		jobs := doc["LaunchDaemons"].(map[string]any)
		services := jobs[mdnsJobKey].(map[string]any)["MachServices"].(map[string]any)
		job, ok := jobs[dnsJobKey].(map[string]any)
		if ok != installed || services[control] != true || (services[service] == true) == installed {
			t.Fatalf("installed=%t: DNS job %#v, mDNS services %#v", installed, job, services)
		}
		if installed && job["MachServices"].(map[string]any)[service] != true {
			t.Fatal("bridge did not claim DNS-SD")
		}
	}
}

// `fwprep job` on a root an older fwprep pruned, stamped or not: chronod and the posters come
// back, without a firmware install. v7 is the stamp an installed root carries today, the one
// the eager chronod job has to reach.
func TestJobRepruneOldRoot(t *testing.T) {
	for _, stamp := range []string{"p1-2-v3\n", "p1-2-v7\n", ""} {
		repruneOldRoot(t, stamp)
	}
}

// pruneLaunchdCache alone, as a failure after it would leave the cache: iDroid's jobs are in it.
func TestPruneKeepsOwnJobs(t *testing.T) {
	root := t.TempDir()
	xpc := filepath.Join(root, "System/Library/xpc")
	if err := os.MkdirAll(xpc, 0o755); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(xpc, "launchd.plist")
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if err := pruneLaunchdCache(root); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	raw, _ := os.ReadFile(cache)
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["LaunchDaemons"].(map[string]any)[installerJobKey] == nil {
		t.Error("installer job missing after prune")
	}
}

func repruneOldRoot(t *testing.T, stamp string) {
	root := t.TempDir()
	xpc := filepath.Join(root, "System/Library/xpc")
	db := filepath.Join(root, "private/var/db/com.apple.xpc.launchd")
	for _, d := range []string{xpc, db} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const chronodKey = "/System/Library/LaunchDaemons/com.apple.chronod.plist"
	const poster = "/System/Library/ExtensionKit/Extensions/CollectionsPoster.appex"
	cache := filepath.Join(xpc, "launchd.plist")
	if err := writePlist(cache+".orig", map[string]any{
		"LaunchDaemons": map[string]any{chronodKey: map[string]any{
			"Label": "com.apple.chronod", "RunAtLoad": true,
			"MachServices": map[string]any{"com.apple.chronoservices": true}}},
		"AppExtensions": map[string]any{poster: map[string]any{}},
	}); err != nil {
		t.Fatal(err)
	}
	// As the older prune left it.
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{}, "AppExtensions": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if stamp != "" {
		if err := os.WriteFile(filepath.Join(xpc, ".launchd.pruned"), []byte(stamp), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := writePlist(filepath.Join(db, "disabled.plist"), map[string]any{"com.apple.chronod": true}); err != nil {
		t.Fatal(err)
	}
	if err := jobCmd([]string{"-root", root}); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	raw, _ := os.ReadFile(cache)
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	job, ok := doc["LaunchDaemons"].(map[string]any)[chronodKey].(map[string]any)
	if !ok || job["RunAtLoad"] != true || job["MachServices"] == nil {
		t.Errorf("chronod job = %#v, want its RunAtLoad kept and its Mach service", job)
	}
	if doc["LaunchDaemons"].(map[string]any)[installerJobKey] == nil {
		t.Error("installer job missing")
	}
	if _, ok := doc["AppExtensions"].(map[string]any)[poster]; !ok {
		t.Error("poster extension still pruned")
	}
	var disabled map[string]any
	raw, _ = os.ReadFile(filepath.Join(db, "disabled.plist"))
	if _, err := plist.Unmarshal(raw, &disabled); err != nil {
		t.Fatal(err)
	}
	if _, ok := disabled["com.apple.chronod"]; ok {
		t.Error("chronod still in disabled.plist")
	}
	if b, _ := os.ReadFile(filepath.Join(xpc, ".launchd.pruned")); string(b) != launchdPruneVersion {
		t.Errorf("stamp = %q", b)
	}
}

// disableDaemons writes via temp+rename, so a failing update leaves existing overrides intact.
func TestDisableDaemonsPreservesExistingOnFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory write permissions")
	}
	db := filepath.Join(t.TempDir(), "com.apple.xpc.launchd")
	if err := os.MkdirAll(db, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(db, "disabled.plist")
	if err := writePlist(path, map[string]any{
		"com.apple.chronod": true,
		"com.example.kept":  true,
	}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(db, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(db, 0o755)

	if err := disableDaemons(db, false); err == nil {
		t.Fatal("expected error writing into read-only directory")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Errorf("disabled.plist was modified on failed write")
	}
	if _, err := os.Stat(filepath.Join(db, "disabled.migrated")); !os.IsNotExist(err) {
		t.Errorf("disabled.migrated created despite failed write: %v", err)
	}
}

// A watch's root gets its cache's patches of this version once; a phone's root is left alone,
// and so is a watch's root that has no cache yet.
func TestWatchCachePatchesAreRefreshedOnce(t *testing.T) {
	mk := func(product string, cache bool) string {
		root := t.TempDir()
		cs := filepath.Join(root, "System/Library/CoreServices")
		if err := os.MkdirAll(cs, 0o755); err != nil {
			t.Fatal(err)
		}
		b, err := plist.Marshal(map[string]any{"ProductName": product}, plist.XMLFormat)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cs, "SystemVersion.plist"), b, 0o644); err != nil {
			t.Fatal(err)
		}
		if cache {
			dir := filepath.Join(root, "System/Library/Caches/com.apple.dyld")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			// Not a cache's header: patchCache leaves such a file alone.
			if err := os.WriteFile(filepath.Join(dir, "dyld_shared_cache_arm64e"), make([]byte, 4096), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	stamp := func(root string) string {
		b, _ := os.ReadFile(filepath.Join(root, "System/Library/Caches/idroid/cache-patches.version"))
		return string(b)
	}
	for _, c := range []struct {
		product string
		cache   bool
		want    string
	}{
		{"iPhone OS", true, ""},
		{"Watch OS", false, ""},
		{"Watch OS", true, watchCachePatchVersion},
	} {
		root := mk(c.product, c.cache)
		for i := 0; i < 2; i++ {
			if err := refreshWatchCachePatches(root); err != nil {
				t.Fatalf("%s cache=%v: %v", c.product, c.cache, err)
			}
		}
		if got := stamp(root); got != c.want {
			t.Errorf("%s cache=%v: stamp %q, want %q", c.product, c.cache, got, c.want)
		}
	}
}

// What a cache's patches replaced is kept beside it, for the cache it was taken from; a word
// kept by an earlier run stays, and a cache without a list of its own keeps nothing.
func TestReplacedWordsAreKeptBesideTheCache(t *testing.T) {
	dir := t.TempDir()
	set := func(uuid string, words map[uint64]uint32) {
		replaced.Lock()
		replaced.uuid, replaced.words = uuid, words
		replaced.Unlock()
	}
	read := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, restoreFile))
		return string(b)
	}
	defer set("", map[uint64]uint32{})

	set("", map[uint64]uint32{0x1000: 1})
	if err := saveReplaced(dir); err != nil || read() != "" {
		t.Fatalf("a cache without a list of its own: %v, %q", err, read())
	}
	set("aa", map[uint64]uint32{0x2000: 0x22, 0x1000: 0x11})
	if err := saveReplaced(dir); err != nil {
		t.Fatal(err)
	}
	if got, want := read(), "uuid aa\n1000 00000011\n2000 00000022\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// A later run that patches one more place, and finds 0x1000 already patched by itself.
	set("aa", map[uint64]uint32{0x3000: 0x33})
	if err := saveReplaced(dir); err != nil {
		t.Fatal(err)
	}
	if got, want := read(), "uuid aa\n1000 00000011\n2000 00000022\n3000 00000033\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// The same address again: the file's word is the firmware's and stays.
	set("aa", map[uint64]uint32{0x1000: 0x99})
	if err := saveReplaced(dir); err != nil {
		t.Fatal(err)
	}
	if got, want := read(), "uuid aa\n1000 00000011\n2000 00000022\n3000 00000033\n"; got != want {
		t.Fatalf("the kept word was replaced: %q", got)
	}
	// Another cache in the same place: its words alone.
	set("bb", map[uint64]uint32{0x1000: 0x44})
	if err := saveReplaced(dir); err != nil {
		t.Fatal(err)
	}
	if got, want := read(), "uuid bb\n1000 00000044\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// The second file has the replaced words that are not the window server's, for a GPU that
// draws for the apps alone; a cache without a list of its own, or without the first file,
// gets none.
func TestTheAppsRestoreFileLeavesOutTheWindowServer(t *testing.T) {
	dir := t.TempDir()
	read := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, appsRestoreFile))
		return string(b)
	}
	if err := saveAppsRestore(dir); err != nil || read() != "" {
		t.Fatalf("without the first file: %v, %q", err, read())
	}
	const uuid = "uuid 5d2c3c24243038ad87c8de1e45cab89c\n"
	all := uuid + "183aca964 00000001\n183e08b14 00000002\n183e08b18 00000003\n1c3c03cfc 00000004\n"
	if err := os.WriteFile(filepath.Join(dir, restoreFile), []byte(all), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := saveAppsRestore(dir); err != nil {
		t.Fatal(err)
	}
	if got, want := read(), uuid+"1c3c03cfc 00000004\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, restoreFile), []byte("uuid aa\n1000 00000011\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := saveAppsRestore(other); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(other, appsRestoreFile)); err == nil {
		t.Fatal("a cache without a list of its own got the second file")
	}
}

// What a fresh preparation and a run of the patches alone both end with: the words this run
// replaced go to the first file, and the second is made from it in the same step.
func TestBothRestoreFilesAreWrittenTogether(t *testing.T) {
	const uuid = "5d2c3c24243038ad87c8de1e45cab89c"
	if _, ok := patchesByCache[uuid]; !ok {
		t.Fatalf("no patches listed for %s", uuid)
	}
	replaced.Lock()
	oldUUID, oldWords := replaced.uuid, replaced.words
	replaced.uuid, replaced.words = uuid, map[uint64]uint32{0x183aca964: 1, 0x1c3c03cfc: 4}
	replaced.Unlock()
	defer func() {
		replaced.Lock()
		replaced.uuid, replaced.words = oldUUID, oldWords
		replaced.Unlock()
	}()
	dir := t.TempDir()
	if err := saveRestoreFiles(dir); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(filepath.Join(dir, restoreFile))
	if got, want := string(first), "uuid "+uuid+"\n183aca964 00000001\n1c3c03cfc 00000004\n"; got != want {
		t.Fatalf("the first file: got %q, want %q", got, want)
	}
	second, _ := os.ReadFile(filepath.Join(dir, appsRestoreFile))
	if got, want := string(second), "uuid "+uuid+"\n1c3c03cfc 00000004\n"; got != want {
		t.Fatalf("the second file: got %q, want %q", got, want)
	}
}

// locationd, back on for the phone's motion sensors, stays off on a watch, which has none.
func TestLocationdIsThePhonesAlone(t *testing.T) {
	for _, watch := range []bool{false, true} {
		db := filepath.Join(t.TempDir(), "com.apple.xpc.launchd")
		if err := disableDaemons(db, watch); err != nil {
			t.Fatal(err)
		}
		var disabled map[string]any
		raw, err := os.ReadFile(filepath.Join(db, "disabled.plist"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := plist.Unmarshal(raw, &disabled); err != nil {
			t.Fatal(err)
		}
		if _, off := disabled["com.apple.locationd"]; off != watch {
			t.Errorf("watch %t: locationd disabled %t", watch, off)
		}
	}
}
