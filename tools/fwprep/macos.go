// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	stdimage "image"
	"image/color"
	"image/jpeg"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/blacktop/go-plist"
)

func isMacTree(dt *dtNode) bool {
	m, _ := dt.prop("model")
	return strings.HasPrefix(cstr(m), "Mac")
}

func macVolumeUUID(bsd string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte("macos-" + bsd))
	return fmt.Sprintf("DAC0%08X-0000-4000-8000-000000000001", h.Sum32()%0xFFFFFFFF)
}

// buildMacRegistry builds the IOKit registry for an Apple Silicon Mac firmware.
// Display TimingElements and IOFBTransform are written with default geometry and synced at
// boot by ikernel (kernel/iokit.cpp:sync_display_timing) to match --panel and --refresh.
func buildMacRegistry(dt *dtNode) *regNode {
	id := &ids{0x100000100}

	modelStr := macDevice
	if v, ok := dt.prop("model"); ok && cstr(v) != "" {
		modelStr = cstr(v)
	}
	compatBytes := []byte("J313AP\x00MacBookAir10,1\x00AppleARM\x00")
	if v, ok := dt.prop("compatible"); ok && len(v) > 0 {
		compatBytes = v
	}
	platName := cstr(compatBytes)
	if platName == "" {
		platName = "J313AP"
	}

	macFills := map[string][]byte{
		"serial-number":           []byte("C02MAC00IDRD\x00"),
		"mlb-serial-number":       []byte("C02MAC000000000AB\x00"),
		"region-info":             []byte("LL/A\x00"),
		"model-number":            []byte("MGN63\x00"),
		"regulatory-model-number": []byte("A2337\x00"),
		"config-number":           make([]byte, 16),
		"unique-chip-id":          u64(0x001A2B3C4D5E7001),
		"chip-id":                 u32(0x8103),
		"board-id":                u32(0x22),
		"mac-address-wifi0":       {0x02, 0xda, 0x7c, 0x00, 0x00, 0x01},
		"mac-address-bluetooth0":  {0x02, 0xda, 0x7c, 0x00, 0x00, 0x02},
		"mac-address-ethernet0":   {0x02, 0xda, 0x7c, 0x00, 0x00, 0x03},
		"local-mac-address":       {0x02, 0xda, 0x7c, 0x00, 0x00, 0x01},
	}

	macAdded := map[string][]kv{
		"sep": {{"sepfw-loaded", vData(u32(1))}},
		// Report an H10 SoC generation in IODeviceTree:/arm-io so MobileGestalt marks
		// buffer-compression unsupported and QuartzCore composites into 8-bit BGRA instead of
		// 2-plane 10-bit 'b3a8'.
		"arm-io": {{"soc-generation", vData("H10\x00")}},
		"chosen": {
			{"display-scale", vData(u32(2))},
		},
	}

	var dtWalk func(n *dtNode) *regNode
	dtWalk = func(n *dtNode) *regNode {
		var props vDict
		for _, p := range n.props {
			if p.placeholder {
				if f, ok := macFills[p.name]; ok {
					props.set(p.name, vData(f))
				}
				continue
			}
			props.set(p.name, vData(p.value))
		}
		name := "device-tree"
		if v, ok := n.prop("name"); ok && cstr(v) != "" {
			name = cstr(v)
		}
		for _, e := range macAdded[name] {
			props.set(e.k, e.v)
		}
		r := &regNode{
			name:   name,
			class:  "IOService",
			chain:  base,
			planes: 2,
			props:  props,
			id:     id.take(),
		}
		for _, c := range n.children {
			v, _ := c.prop("name")
			if removed[cstr(v)] {
				continue
			}
			r.children = append(r.children, dtWalk(c))
		}
		return r
	}

	tree := dtWalk(dt)

	ioResources := service("IOResources", "IOResources", base, vDict{
		{"IOKit", vBool(true)},
		{"IOBSD", vBool(true)},
		{"IOConsoleUsers", vBool(true)},
	}, id)
	ioResources.children = []*regNode{
		service("AppleKeyStore", "AppleKeyStore", base, nil, id),
		{
			name:   "IOHIDSystem",
			class:  "IOHIDSystem",
			chain:  cat(base, "IOHIDSystem"),
			planes: 1,
			id:     id.take(),
			props: vDict{
				{"IOClass", vStr("IOHIDSystem")},
				{"IOProviderClass", vStr("IOResources")},
				{"IOUserClientClass", vStr("IOHIDParamUserClient")},
				{"HIDIdleTime", vNum(0)},
				{"HIDClickTime", vNum(500000000)},
				{"HIDKeyRepeat", vNum(83333333)},
				{"HIDInitialKeyRepeat", vNum(500000000)},
				{"HIDClickSpace", vData(append(u32(5), u32(5)...))},
				{"HIDParameters", vDict{
					{"HIDClickTime", vNum(500000000)},
					{"HIDKeyRepeat", vNum(83333333)},
					{"HIDInitialKeyRepeat", vNum(500000000)},
					{"HIDPointerAcceleration", vNum(0x10000)},
					{"HIDScrollAcceleration", vNum(0x10000)},
					{"HIDTrackpadAcceleration", vNum(0x10000)},
					{"HIDClickSpace", vData(append(u32(5), u32(5)...))},
				}},
			},
		},
	}

	services := []*regNode{
		service("AppleMobileFileIntegrity", "AppleMobileFileIntegrity", base, nil, id),
		service("IOPMrootDomain", "IOPMrootDomain", base, vDict{
			{"SleepSupported", vBool(false)},
			{"System Capabilities", vNum(0x1f)},
		}, id),
		service("IOSurfaceRoot", "IOSurfaceRoot", base, nil, id),
		service("AppleSEPManager", "AppleSEPManager", base, nil, id),
		service("IOKitDiagnostics", "IOKitDiagnostics", base, nil, id),
		service("IOUserServer", "IOUserServer", base, nil, id),
	}

	// APFS storage hierarchy for macOS (System sealed + Data RW + Preboot + VM + iSC).
	media := []string{"IOMedia", "IOStorage", "IOService", "IORegistryEntry", "OSObject"}
	const apfsContent = "41504653-0000-11AA-AA11-00306543ECAC"
	roleValues := map[string]uint64{
		"System": 0x1, "User": 0x2, "Recovery": 0x4, "VM": 0x8, "Preboot": 0x10,
		"Installer": 0x20, "Data": 0x40, "Update": 0xC0, "xART": 0x100, "Hardware": 0x140,
	}
	volume := func(bsd, role, name string, writable, sealed bool, snapshot string) *regNode {
		parts := strings.Split(bsd, "s")
		minor, _ := strconv.Atoi(parts[len(parts)-1])
		sealedStr := "No"
		if sealed {
			sealedStr = "Yes"
		}
		props := vDict{
			{"BSD Name", vStr(bsd)}, {"RoleValue", vNum(roleValues[role])},
			{"BSD Major", vNum(1)}, {"BSD Minor", vNum(uint64(minor + 3))},
			{"Role", strs(role)}, {"FullName", vStr(name)}, {"UUID", vStr(macVolumeUUID(bsd))},
			{"Content", vStr(apfsContent)}, {"Writable", vBool(writable)}, {"Sealed", vStr(sealedStr)},
			{"Whole", vBool(false)}, {"Leaf", vBool(true)}, {"Removable", vBool(false)},
			{"Ejectable", vBool(false)}, {"Encrypted", vBool(false)}, {"Size", vNum(64 << 30)},
			{"Preferred Block Size", vNum(4096)}, {"Open", vBool(true)}, {"Status", vStr("Online")},
		}
		var kids []*regNode
		if snapshot != "" {
			kids = append(kids, &regNode{
				name: snapshot, class: "AppleAPFSSnapshot",
				chain: cat(media, "AppleAPFSSnapshot"), planes: 1, id: id.take(),
				props: vDict{
					{"BSD Name", vStr(bsd + "s1")}, {"Role", strs(role)},
					{"Content", vStr(apfsContent)}, {"Writable", vBool(false)},
				},
			})
		}
		return &regNode{
			name: name, class: "AppleAPFSVolume", chain: cat(media, "AppleAPFSVolume"),
			planes: 1, id: id.take(), props: props, children: kids,
		}
	}
	container := &regNode{
		name: "AppleAPFSContainer", class: "AppleAPFSContainer",
		chain:  []string{"AppleAPFSContainer", "IOStorage", "IOService", "IORegistryEntry", "OSObject"},
		planes: 1, id: id.take(),
		props: vDict{
			{"BSD Name", vStr("disk0s1")},
			{"Content", vStr("EF57347C-0000-11AA-AA11-00306543ECAC")},
			{"UUID", vStr("DAC00000-0000-4000-8000-0000000000C0")},
		},
		children: []*regNode{
			volume("disk0s1s1", "System", "Macintosh HD", false, true, "com.apple.os.update-0000000000000000"),
			volume("disk0s1s2", "Data", "Data", true, false, ""),
			volume("disk0s1s3", "Preboot", "Preboot", true, false, ""),
			volume("disk0s1s4", "VM", "VM", true, false, ""),
			volume("disk0s1s5", "Recovery", "Recovery", true, false, ""),
			volume("disk0s1s6", "Update", "Update", true, false, ""),
		},
	}
	const iscGUID = "69646961-6700-11AA-AA11-00306543ECAC"
	iscContainer := &regNode{
		name: "AppleAPFSContainer", class: "AppleAPFSContainer",
		chain:  []string{"AppleAPFSContainer", "IOStorage", "IOService", "IORegistryEntry", "OSObject"},
		planes: 1, id: id.take(),
		props: vDict{
			{"BSD Name", vStr("disk0s2")},
			{"Content", vStr("EF57347C-0000-11AA-AA11-00306543ECAC")},
			{"UUID", vStr("DAC00000-0000-4000-8000-0000000000C1")},
		},
		children: []*regNode{
			volume("disk0s2s1", "Preboot", "iSCPreboot", true, false, ""),
			volume("disk0s2s2", "xART", "xART", true, false, ""),
			volume("disk0s2s3", "Hardware", "Hardware", true, false, ""),
		},
	}
	physical := &regNode{
		name: "APPLE SSD", class: "IOMedia", chain: media, planes: 1, id: id.take(),
		props: vDict{
			{"BSD Name", vStr("disk0")}, {"Whole", vBool(true)}, {"Size", vNum(128 << 30)},
			{"BSD Major", vNum(1)}, {"BSD Minor", vNum(0)}, {"Preferred Block Size", vNum(4096)},
			{"Content", vStr("GUID_partition_scheme")},
		},
		children: []*regNode{
			{
				name: "Container", class: "IOMedia", chain: media, planes: 1, id: id.take(),
				props: vDict{
					{"BSD Name", vStr("disk0s1")},
					{"Content", vStr(strings.Replace(apfsContent, "41504653", "7C3457EF", 1))},
					{"Content Hint", vStr(strings.Replace(apfsContent, "41504653", "7C3457EF", 1))},
					{"BSD Major", vNum(1)}, {"BSD Minor", vNum(1)}, {"Preferred Block Size", vNum(4096)},
					{"Whole", vBool(false)}, {"Size", vNum(128 << 30)},
				},
				children: []*regNode{container},
			},
			{
				name: "iSCContainer", class: "IOMedia", chain: media, planes: 1, id: id.take(),
				props: vDict{
					{"BSD Name", vStr("disk0s2")},
					{"Content", vStr(iscGUID)},
					{"Content Hint", vStr(iscGUID)},
					{"BSD Major", vNum(1)}, {"BSD Minor", vNum(2)}, {"Preferred Block Size", vNum(4096)},
					{"Whole", vBool(false)}, {"Size", vNum(512 << 20)},
				},
				children: []*regNode{iscContainer},
			},
		},
	}
	services = append(services, physical)

	// HID services: desktop keyboard (0x01/0x06), trackpad pointer (0x01/0x02), consumer buttons (0x0C/0x01).
	services = append(services,
		hidService(id, "keyboard", "Apple Internal Keyboard", 0x01, 0x06, nil),
		hidService(id, "pointer", "Apple Internal Trackpad", 0x01, 0x02, nil),
		hidService(id, "buttons", "Buttons", 0x0C, 0x01, nil),
	)

	var find func(n *regNode, name string) *regNode
	find = func(n *regNode, name string) *regNode {
		if n.name == name {
			return n
		}
		for _, c := range n.children {
			if r := find(c, name); r != nil {
				return r
			}
		}
		return nil
	}
	var drop func(n *regNode, name string)
	drop = func(n *regNode, name string) {
		kept := n.children[:0]
		for _, c := range n.children {
			if c.name != name {
				kept = append(kept, c)
			}
		}
		n.children = kept
		for _, c := range n.children {
			drop(c, name)
		}
	}
	drop(tree, "wlan")
	drop(tree, "baseband")
	drop(tree, "dispext0")
	drop(tree, "dart-dispext0")

	if dispNode := find(tree, "disp0"); dispNode != nil {
		dispNode.children = append(dispNode.children, &regNode{
			name:   "disp0",
			class:  "IOMobileFramebufferShim",
			chain:  cat(base, "IOMobileFramebufferShim", "AppleCLCD2", "AppleCLCD", "IOMobileFramebufferAP", "IOMobileFramebuffer"),
			planes: 1,
			id:     id.take(),
			props: vDict{
				{"IOClass", vStr("IOMobileFramebufferShim")},
				{"IOProviderClass", vStr("AppleARMIODevice")},
				{"IOUserClientClass", vStr("IOMobileFramebufferUserClient")},
				{"IOMFBDisplayExternal", vBool(false)},
				{"IOMFBSupportsRotation", vBool(true)},
				{"IOMFBNumLayers", vDict{
					{"MaxNumLayers", vU32(1)},
					{"FullFrameRequired", vBool(true)},
				}},
				{"IOFBTransform", vU32(0)},
				{"IOMFBUUID", vStr("00000000-0000-0000-0000-000000000001")},
				{"DisplayContainerID", vStr("00000000-0000-0000-0000-000000000001")},
				{"IOMFBDisplayRefresh", vU32(60)},
				{"Transport", vDict{
					{"Downstream", vStr("DisplayPort")},
					{"Upstream", vStr("DisplayPort")},
				}},
				{"DisplayAttributes", vDict{
					{"ProductAttributes", vDict{
						{"ManufacturerID", vStr("APP")},
						{"LegacyManufacturerID", vU32(0x0610)},
						{"ProductID", vU32(0xA050)},
						{"ProductName", vStr("Color LCD")},
						{"SerialNumber", vU32(0)},
						{"YearOfManufacture", vU32(2025)},
						{"WeekOfManufacture", vU32(1)},
						{"MaxHorizontalImageSize", vU32(13)},
						{"MaxVerticalImageSize", vU32(6)},
					}},
					{"DefaultColorSpaceIsSRGB", vBool(true)},
					{"Chromaticity", vDict{
						{"Red", vDict{{"X", vU32(41943)}, {"Y", vU32(21627)}}},
						{"Green", vDict{{"X", vU32(19661)}, {"Y", vU32(39322)}}},
						{"Blue", vDict{{"X", vU32(9830)}, {"Y", vU32(3932)}}},
					}},
					{"DefaultWhitePoint", vDict{{"X", vU32(20493)}, {"Y", vU32(21561)}}},
				}},
				{"ColorElements", vArray{
					vDict{
						{"ID", vU32(1)},
						{"PixelEncoding", vU32(0)},
						{"Depth", vU32(8)},
						{"Colorimetry", vU32(1)},
						{"EOTF", vU32(0)},
						{"DynamicRange", vU32(0)},
						{"Range", vU32(0)},
						{"Score", vU32(1)},
					},
				}},
				{"TimingElements", vArray{
					vDict{
						{"ID", vU32(1)},
						{"IsPreferred", vBool(true)},
						{"IsVirtual", vBool(false)},
						{"Score", vU32(1)},
						{"HorizontalAttributes", vDict{
							{"Active", vU32(2340)},
							{"Total", vU32(2420)},
							{"PreciseSyncRate", vU32(60 << 16)},
							{"SyncRate", vU32(60 << 16)},
						}},
						{"VerticalAttributes", vDict{
							{"Active", vU32(1080)},
							{"Total", vU32(1140)},
							{"PreciseSyncRate", vU32(60 << 16)},
							{"SyncRate", vU32(60 << 16)},
						}},
						{"ColorModes", vArray{vU32(1)}},
					},
				}},
			},
		})
	}

	platform := &regNode{
		name:   platName,
		class:  "AppleARMPE",
		chain:  []string{"AppleARMPE", "IOPlatformExpertDevice", "IOPlatformExpert", "IOService", "IORegistryEntry", "OSObject"},
		planes: 1,
		id:     id.take(),
		props: vDict{
			{"IOPlatformSerialNumber", vStr("C02MAC00IDRD")},
			{"IOPlatformUUID", vStr("6B0E3C9A-DAC0-4F2A-9C11-DAC000000001")},
			{"model", vData(modelStr + "\x00")},
			{"compatible", vData(compatBytes)},
			{"IOPolledInterface", vStr("")},
		},
		children: services,
	}

	return &regNode{
		name:   "Root",
		class:  "IORegistryEntry",
		chain:  []string{"IORegistryEntry", "OSObject"},
		planes: 3,
		id:     0x100000100 - 1,
		props: vDict{
			{"IOKitBuildVersion", vStr("Darwin Kernel Version 27.2.0")},
			{"OSKernelCPUType", vU32(0x0100000C)},
			{"OSKernelCPUSubtype", vU32(2)},
			{"IORegistryPlanes", vDict{
				{"IOService", vStr("IOService")},
				{"IODeviceTree", vStr("IODeviceTree")},
			}},
		},
		children: []*regNode{ioResources, platform, tree},
	}
}

// pbkdf2SHA512 implements RFC 2898 PBKDF2-HMAC-SHA512 using only Go's standard library.
func pbkdf2SHA512(password, salt []byte, iter, keyLen int) []byte {
	const hLen = sha512.Size
	numBlocks := (keyLen + hLen - 1) / hLen
	out := make([]byte, 0, numBlocks*hLen)
	var blockIdx [4]byte
	for b := 1; b <= numBlocks; b++ {
		mac := hmac.New(sha512.New, password)
		mac.Write(salt)
		binary.BigEndian.PutUint32(blockIdx[:], uint32(b))
		mac.Write(blockIdx[:])
		u := mac.Sum(nil)
		t := make([]byte, hLen)
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func copyTreeIfMissing(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if _, err := os.Lstat(target); err == nil {
				return nil
			}
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			return os.Symlink(link, target)
		}
		if info.IsDir() {
			mode := info.Mode().Perm() | 0o700
			if err := os.MkdirAll(target, mode); err != nil {
				return err
			}
			return os.Chmod(target, mode)
		}
		if _, err := os.Lstat(target); err == nil {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return copyFile(p, target)
	})
}

func writePlistIfMissing(path string, v any) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	return writePlist(path, v)
}

func writeXMLPlist(path string, v any) error {
	b, err := plist.Marshal(v, plist.XMLFormat)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// prescaleWallpaper aspect-fills src into tw x th JPEG at dst so Aqua desktop loads in <50 ms.
func prescaleWallpaper(src, dst string, tw, th int) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	img, err := jpeg.Decode(f)
	if err != nil {
		return err
	}
	sb := img.Bounds()
	sw, sh := sb.Dx(), sb.Dy()
	if sw <= 0 || sh <= 0 {
		return fmt.Errorf("empty wallpaper")
	}
	scale := math.Max(float64(tw)/float64(sw), float64(th)/float64(sh))
	cropW := float64(tw) / scale
	cropH := float64(th) / scale
	ox := float64(sb.Min.X) + (float64(sw)-cropW)/2.0
	oy := float64(sb.Min.Y) + (float64(sh)-cropH)/2.0

	out := stdimage.NewRGBA(stdimage.Rect(0, 0, tw, th))
	for y := 0; y < th; y++ {
		sy := oy + (float64(y)+0.5)/scale - 0.5
		y0 := int(math.Floor(sy))
		fy := sy - float64(y0)
		y1 := y0 + 1
		if y0 < sb.Min.Y {
			y0 = sb.Min.Y
		}
		if y1 >= sb.Max.Y {
			y1 = sb.Max.Y - 1
		}
		for x := 0; x < tw; x++ {
			sx := ox + (float64(x)+0.5)/scale - 0.5
			x0 := int(math.Floor(sx))
			fx := sx - float64(x0)
			x1 := x0 + 1
			if x0 < sb.Min.X {
				x0 = sb.Min.X
			}
			if x1 >= sb.Max.X {
				x1 = sb.Max.X - 1
			}
			r00, g00, b00, _ := img.At(x0, y0).RGBA()
			r10, g10, b10, _ := img.At(x1, y0).RGBA()
			r01, g01, b01, _ := img.At(x0, y1).RGBA()
			r11, g11, b11, _ := img.At(x1, y1).RGBA()
			lerp := func(c00, c10, c01, c11 uint32) uint8 {
				top := float64(c00)*(1-fx) + float64(c10)*fx
				bot := float64(c01)*(1-fx) + float64(c11)*fx
				v := (top*(1-fy) + bot*fy) / 257.0
				if v < 0 {
					return 0
				}
				if v > 255 {
					return 255
				}
				return uint8(v + 0.5)
			}
			out.SetRGBA(x, y, color.RGBA{
				R: lerp(r00, r10, r01, r11),
				G: lerp(g00, g10, g01, g11),
				B: lerp(b00, b10, b01, b11),
				A: 255,
			})
		}
	}
	w, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer w.Close()
	return jpeg.Encode(w, out, &jpeg.Options{Quality: 90})
}

const macDesktopInitRuby = `#!/usr/bin/ruby
# SPDX-License-Identifier: GPL-3.0-or-later

require "fiddle"
$stdout.sync = true
$stderr.sync = true

cg = Fiddle.dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
sl = Fiddle.dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight")
main_id_fn = Fiddle::Function.new(cg["CGMainDisplayID"], [], Fiddle::TYPE_INT)
rot_fn = Fiddle::Function.new(sl["SLSSetDisplayRotation"], [Fiddle::TYPE_INT, Fiddle::TYPE_INT], Fiddle::TYPE_INT)
w_fn = Fiddle::Function.new(cg["CGDisplayPixelsWide"], [Fiddle::TYPE_INT], Fiddle::TYPE_SIZE_T)
h_fn = Fiddle::Function.new(cg["CGDisplayPixelsHigh"], [Fiddle::TYPE_INT], Fiddle::TYPE_SIZE_T)

# Rotate to 270 deg CCW landscape only when the panel is portrait (no-op on native landscape panels).
15.times do
  did = main_id_fn.call
  if did != 0
    break if w_fn.call(did) > h_fn.call(did)
    r = rot_fn.call(did, 270)
    break if r == 0
  end
  sleep 0.5
end

# Host Desktop backdrop in the Aqua user session.
if File.exist?("/tmp/idroid-backdrop.pid")
  old = File.read("/tmp/idroid-backdrop.pid").to_i
  exit 0 if old > 1 && old != Process.pid && (Process.kill(0, old) rescue false)
end
File.write("/tmp/idroid-backdrop.pid", Process.pid.to_s) rescue nil

objc = Fiddle.dlopen("/usr/lib/libobjc.A.dylib")
Fiddle.dlopen("/System/Library/Frameworks/Foundation.framework/Foundation")
Fiddle.dlopen("/System/Library/Frameworks/AppKit.framework/AppKit")

get_cls = Fiddle::Function.new(objc["objc_getClass"], [Fiddle::TYPE_VOIDP], Fiddle::TYPE_VOIDP)
sel_reg = Fiddle::Function.new(objc["sel_registerName"], [Fiddle::TYPE_VOIDP], Fiddle::TYPE_VOIDP)
msg0 = Fiddle::Function.new(objc["objc_msgSend"], [Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP], Fiddle::TYPE_VOIDP)
msg1 = Fiddle::Function.new(objc["objc_msgSend"], [Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP], Fiddle::TYPE_VOIDP)
msg1_i = Fiddle::Function.new(objc["objc_msgSend"], [Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP, Fiddle::TYPE_LONG], Fiddle::TYPE_VOIDP)
msg_rect_init = Fiddle::Function.new(
  objc["objc_msgSend"],
  [Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP,
   Fiddle::TYPE_DOUBLE, Fiddle::TYPE_DOUBLE, Fiddle::TYPE_DOUBLE, Fiddle::TYPE_DOUBLE,
   Fiddle::TYPE_LONG, Fiddle::TYPE_LONG, Fiddle::TYPE_CHAR],
  Fiddle::TYPE_VOIDP
)
msg_rect_only = Fiddle::Function.new(
  objc["objc_msgSend"],
  [Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP,
   Fiddle::TYPE_DOUBLE, Fiddle::TYPE_DOUBLE, Fiddle::TYPE_DOUBLE, Fiddle::TYPE_DOUBLE],
  Fiddle::TYPE_VOIDP
)

nsstr = ->(s) { msg1.call(get_cls.call("NSString"), sel_reg.call("stringWithUTF8String:"), s) }
app = msg0.call(get_cls.call("NSApplication"), sel_reg.call("sharedApplication"))
msg1_i.call(app, sel_reg.call("setActivationPolicy:"), 2)

did = main_id_fn.call
pw = w_fn.call(did).to_f
ph = h_fn.call(did).to_f
pw = 1170.0 if pw < 100.0
ph = 540.0 if ph < 100.0

win = msg_rect_init.call(
  msg0.call(get_cls.call("NSWindow"), sel_reg.call("alloc")),
  sel_reg.call("initWithContentRect:styleMask:backing:defer:"),
  0.0, 0.0, pw, ph, 0, 2, 0
)
msg1_i.call(win, sel_reg.call("setLevel:"), -2147483610)
msg1_i.call(win, sel_reg.call("setIgnoresMouseEvents:"), 1)
msg1_i.call(win, sel_reg.call("setCollectionBehavior:"), 81)
msg1_i.call(win, sel_reg.call("setHasShadow:"), 0)

img_path = File.exist?("/Library/Application Support/iDroid/wallpaper.jpg") ? "/Library/Application Support/iDroid/wallpaper.jpg" : "/System/Library/Wallpapers/.default/DefaultAerial.jpg"
img = msg1.call(
  msg0.call(get_cls.call("NSImage"), sel_reg.call("alloc")),
  sel_reg.call("initWithContentsOfFile:"),
  nsstr.call(img_path)
)
# Aspect-fill any display aspect ratio (phones and tablets alike).
src_w = img_path.end_with?("wallpaper.jpg") ? 2340.0 : 16.0
src_h = img_path.end_with?("wallpaper.jpg") ? 1080.0 : 9.0
sc = [pw / src_w, ph / src_h].max
iw = src_w * sc
ih = src_h * sc
ix = (pw - iw) / 2.0
iy = (ph - ih) / 2.0

root_v = msg_rect_only.call(
  msg0.call(get_cls.call("NSView"), sel_reg.call("alloc")),
  sel_reg.call("initWithFrame:"),
  0.0, 0.0, pw, ph
)
iv = msg_rect_only.call(
  msg0.call(get_cls.call("NSImageView"), sel_reg.call("alloc")),
  sel_reg.call("initWithFrame:"),
  ix, iy, iw, ih
)
msg1_i.call(iv, sel_reg.call("setImageScaling:"), 1)
msg1.call(iv, sel_reg.call("setImage:"), img)
msg1.call(root_v, sel_reg.call("addSubview:"), iv)
msg1.call(win, sel_reg.call("setContentView:"), root_v)
msg1.call(win, sel_reg.call("orderFrontRegardless"), nil)
msg0.call(app, sel_reg.call("run"))
`

var macCoreDaemons = map[string]bool{
	"com.apple.logd":                           true,
	"com.apple.notifyd":                        true,
	"com.apple.cfprefsd.xpc.daemon":            true,
	"com.apple.distnoted.xpc.daemon":           true,
	"com.apple.opendirectoryd":                 true,
	"com.apple.syslogd":                        true,
	"com.apple.configd":                        true,
	"com.apple.diskarbitrationd":               true,
	"com.apple.securityd":                      true,
	"com.apple.trustd":                         true,
	"com.apple.runningboardd":                  true,
	"com.apple.usermanagerd":                   true,
	"com.apple.WindowServer":                   true,
	"com.apple.hidd":                           true,
	"com.apple.logind":                         true,
	"com.apple.loginwindow":                    true,
	"com.apple.audio.coreaudiod":               true,
	"com.apple.UserEventAgent-System":          true,
	"com.apple.lsd":                            true,
	"com.apple.iconservices.iconservicesagent": true,
	"com.apple.iconservices.iconservicesd":     true,
}

var macDisabledDaemons = map[string]bool{
	"com.apple.DumpPanic":                     true,
	"com.apple.DumpPanicRecoveryOS":           true,
	"com.apple.watchdogd":                     true,
	"com.apple.fairplayd":                     true,
	"com.apple.AppleQEMUGuestAgent":           true,
	"com.apple.analyticsd":                    true,
	"com.apple.osanalytics.osanalyticshelper": true,
	"com.apple.systemstats.daily":             true,
	"com.apple.systemstats.analysis":          true,
	"com.apple.softwareupdated":               true,
	"com.apple.mobileassetd":                  true,
	"com.apple.wifid":                         true,
	"com.apple.wifiFirmwareLoader":            true,
	"com.apple.bluetoothd":                    true,
	"com.apple.CommCenter":                    true,
	"com.apple.locationd":                     true,
	"com.apple.cloudd":                        true,
	"com.apple.apsd":                          true,
	"com.apple.backupd":                       true,
	"com.apple.homed":                         true,
	"com.apple.spotlightknowledged":           true,
	"com.apple.mds":                           true,
	"com.apple.mds_stores":                    true,
	"com.apple.mds_spindump":                  true,
	"com.apple.scsid":                         true,
	"com.apple.IOMFB_bics_daemon":             true,
	"com.apple.thermalmonitord":               true,
	"com.apple.peakpowermanagerd":             true,
	"com.apple.corebrightnessd":               true,
	"com.apple.corerepaird":                   true,
	"com.apple.remoted":                       true,
	"com.apple.CSCSupportd":                   true,
	"com.apple.clocksyncd":                    true,
	"com.apple.powerd":                        true,
	"com.apple.AppSSODaemon":                  true,
	"com.apple.AppSSOAgent.login":             true,
	"com.apple.timed":                         true,
	"com.apple.colorsyncd":                    true,
	"com.apple.AMPDeviceDiscoveryAgent":       true,
	"com.apple.Siri.agent":                    true,
	"com.apple.sirittsd":                      true,
	"com.apple.SiriTTSTrainingAgent":          true,
	"com.apple.sysextd":                       true,
	"com.apple.mdmclient.daemon":              true,
	"com.apple.mdmclient.daemon.runatboot":    true,
	"com.apple.systemkeychain":                true,
	"com.apple.metadata.mds":                  true,
	"com.apple.metadata.mds.index":            true,
	"com.apple.metadata.mds.scan":             true,
	"com.apple.metadata.mds.spindump":         true,
	"com.apple.postfix.master":                true,
	"com.apple.postfix.newaliases":            true,
	"com.apple.findmymacd":                    true,
}

// Core user-session LaunchAgents that keep RunAtLoad/KeepAlive verbatim for LoginWindow
// and Aqua Desktop. Every other non-disabled LaunchAgent has RunAtLoad/KeepAlive/LaunchEvents
// stripped so it only spawns on demand via MachServices instead of launching ~180 idle cloud
// and AI agents at login.
var macCoreAgents = map[string]bool{
	"com.apple.Dock":                                         true,
	"com.apple.Dock.agent":                                   true,
	"com.apple.Finder":                                       true,
	"com.apple.WindowManager":                                true,
	"com.apple.WindowManager.agent":                          true,
	"com.apple.SystemUIServer":                               true,
	"com.apple.SystemUIServer.agent":                         true,
	"com.apple.controlcenter":                                true,
	"com.apple.controlcenter.PreloginSystemBannerRenderer":   true,
	"com.apple.notificationcenterui":                         true,
	"com.apple.notificationcenterui.agent":                   true,
	"com.apple.UserEventAgent-Aqua":                          true,
	"com.apple.UserEventAgent-LoginWindow":                   true,
	"com.apple.cfprefsd.xpc.agent":                           true,
	"com.apple.distnoted.xpc.agent":                          true,
	"com.apple.pboard":                                       true,
	"com.apple.fontd":                                        true,
	"com.apple.fontd.useragent":                              true,
	"com.apple.iconservices.iconservicesagent":               true,
	"com.apple.imklaunchagent":                               true,
	"com.apple.TextInputMenuAgent":                           true,
	"com.apple.TextInputSwitcher":                            true,
	"com.apple.talagent":                                     true,
	"com.apple.coreservices.uiagent":                         true,
	"com.apple.coreservices.sharedfilelistd":                 true,
	"com.apple.lsd":                                          true,
	"com.apple.tccd":                                         true,
	"com.apple.trustd.agent":                                 true,
	"com.apple.secinitd":                                     true,
	"com.apple.CoreAuthentication.agent":                     true,
	"com.apple.wallpaper":                                    true,
	"com.apple.wallpaper.agent":                              true,
	"dev.idroid.macos.desktop":                               true,
}

// Cloud, Siri/AI, and hardware-only agents that consume gigabytes of RAM or
// crash-loop in the guest even when poked on demand.
var macDisabledAgents = map[string]bool{
	"com.apple.Siri":                                        true,
	"com.apple.Siri.agent":                                  true,
	"com.apple.siriknowledged":                              true,
	"com.apple.sirittsd":                                    true,
	"com.apple.SiriTTSTrainingAgent":                        true,
	"com.apple.assistantd":                                  true,
	"com.apple.assistant_service":                           true,
	"com.apple.siriactionsd":                                true,
	"com.apple.intelligenceflowd":                           true,
	"com.apple.intelligencecontextd":                        true,
	"com.apple.intelligenceplatformd":                       true,
	"com.apple.intelligencetasksd":                          true,
	"com.apple.visualintelligenced":                         true,
	"com.apple.callintelligenced":                           true,
	"com.apple.GenerativeFunctions.agentstored":             true,
	"com.apple.campo":                                       true,
	"com.apple.generativeexperiencesd":                      true,
	"com.apple.SoftwareUpdateNotificationManager":           true,
	"com.apple.softwareupdate_notify_agent":                 true,
	"com.apple.sharingd":                                    true,
	"com.apple.cloudd":                                      true,
	"com.apple.bird":                                        true,
	"com.apple.itunescloudd":                                true,
	"com.apple.findmydevice-user-agent":                     true,
	"com.apple.findmylocateagent":                           true,
	"com.apple.icloud.findmydeviced.findmydevice-user-agent": true,
	"com.apple.icloud.searchpartyuseragent":                 true,
	"com.apple.searchpartyd":                                true,
	"com.apple.identityservicesd":                           true,
	"com.apple.imagent":                                     true,
	"com.apple.callservicesd":                               true,
	"com.apple.telephonyutilities.callservicesd":            true,
	"com.apple.CommCenter-osx":                              true,
	"com.apple.remindd":                                     true,
	"com.apple.suggestd":                                    true,
	"com.apple.AppSSOAgent":                                 true,
	"com.apple.CoreLocationAgent":                           true,
	"com.apple.AirPlayUIAgent":                              true,
	"com.apple.chronod":                                     true,
	"com.apple.rapportd":                                    true,
	"com.apple.audioaccessoryd":                             true,
	"com.apple.routined":                                    true,
	"com.apple.amsaccountsd":                                true,
	"com.apple.amsengagementd":                              true,
	"com.apple.appleaccountd":                               true,
	"com.apple.parsecd":                                     true,
	"com.apple.linkd":                                       true,
	"com.apple.transparencyd":                               true,
	"com.apple.ScreenTimeAgent":                             true,
	"com.apple.knowledge-agent":                             true,
	"com.apple.photoanalysisd":                              true,
	"com.apple.mediaanalysisd":                              true,
	"com.apple.photolibraryd":                               true,
	"com.apple.askpermissiond":                              true,
	"com.apple.AskPermissionUI":                             true,
	"com.apple.assistant_cdmd":                              true,
	"com.apple.siriappintentsd":                             true,
	"com.apple.siriinferenced":                              true,
	"com.apple.BiomeAgent":                                  true,
	"com.apple.biomesyncd":                                  true,
	"com.apple.corespotlightd":                              true,
	"com.apple.corespotlightservice":                        true,
	"com.apple.managedcorespotlightd":                       true,
	"com.apple.spotlightknowledged.importer":                true,
	"com.apple.spotlightknowledged.updater":                 true,
	"com.apple.findmy.findmylocateagent":                    true,
	"com.apple.findmymacmessenger":                          true,
	"com.apple.ScreenTimeSettingsAgent":                     true,
	"com.apple.UsageTrackingAgent":                          true,
	"com.apple.commerce":                                    true,
	"com.apple.synapse.contentlinkingd":                     true,
	"com.apple.ap.promotedcontentd":                         true,
	"com.apple.appleseed.seedusaged":                        true,
	"com.apple.appleseed.seedusaged.postinstall":            true,
	"com.apple.StatusKitAgent":                              true,
	"com.apple.PowerUIAgent":                                true,
}

func macJobProgram(job map[string]any) string {
	if p, ok := job["Program"].(string); ok && p != "" {
		return p
	}
	if args, ok := job["ProgramArguments"].([]any); ok && len(args) > 0 {
		if s, ok := args[0].(string); ok {
			return s
		}
	}
	return ""
}

// pruneMacLaunchd trims hardware- and cloud-only Apple daemons from the offline system
// image's launchd cache and LaunchDaemons/LaunchAgents directories so boot stays responsive.
// It never adds any iDroid jobs under /System (the desktop helper lives strictly on the
// writable Data volume under /Library/LaunchAgents).
func pruneMacLaunchd(root string) error {
	cachePath := filepath.Join(root, "System/Library/xpc/launchd.plist")
	origPath := cachePath + ".orig"
	if _, err := os.Stat(origPath); os.IsNotExist(err) {
		raw, err := os.ReadFile(cachePath)
		if err != nil {
			return err
		}
		if err := os.WriteFile(origPath, raw, 0o644); err != nil {
			return err
		}
	}
	raw, err := os.ReadFile(origPath)
	if err != nil {
		return err
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if lds, ok := doc["LaunchDaemons"].(map[string]any); ok {
		for key, rawJob := range lds {
			job, ok := rawJob.(map[string]any)
			if !ok {
				continue
			}
			label, _ := job["Label"].(string)
			baseLabel := strings.TrimSuffix(filepath.Base(key), ".plist")
			isAgent := strings.HasPrefix(key, "/System/Library/LaunchAgents/")
			// Preserve the firmware's activation daemon definition verbatim.
			if label == "com.apple.mobileactivationd" {
				continue
			}
			prog := macJobProgram(job)
			if isAgent {
				if macDisabledAgents[label] || macDisabledAgents[baseLabel] {
					delete(lds, key)
					continue
				}
			} else if macDisabledDaemons[label] {
				delete(lds, key)
				continue
			}
			if prog != "" {
				if _, err := os.Stat(filepath.Join(root, strings.TrimPrefix(prog, "/"))); err != nil {
					delete(lds, key)
					continue
				}
			}
			if label == "com.apple.WindowServer" {
				env, _ := job["EnvironmentVariables"].(map[string]any)
				if env == nil {
					env = map[string]any{}
					job["EnvironmentVariables"] = env
				}
				env["CA_DISABLE_SCL_CURSOR"] = "1"
			}
			if isAgent {
				if macCoreAgents[label] || macCoreAgents[baseLabel] {
					continue
				}
				delete(job, "RunAtLoad")
				delete(job, "KeepAlive")
				delete(job, "LaunchEvents")
				delete(job, "StartInterval")
				delete(job, "StartCalendarInterval")
				continue
			}
			if macCoreDaemons[label] {
				if label == "com.apple.syslogd" {
					le, _ := job["LaunchEvents"].(map[string]any)
					if le == nil {
						le = map[string]any{}
						job["LaunchEvents"] = le
					}
					if _, exists := le["com.apple.notifyd.matching"]; !exists {
						le["com.apple.notifyd.matching"] = map[string]any{
							"dev.idroid.notifyd.keep": map[string]any{
								"Notification": "dev.idroid.notifyd.keep",
							},
						}
					}
				}
				continue
			}
			delete(job, "RunAtLoad")
			delete(job, "KeepAlive")
			delete(job, "LaunchEvents")
		}
		// Register the Aqua desktop backdrop helper in launchd.plist with KeepAlive=true (same as
		// UserEventAgent-Aqua) so launchd starts it immediately at Aqua session bootstrap instead
		// of deferring it behind loginwindow's 60-second RunAtLoad / Login Items barrier.
		if _, err := os.Stat(filepath.Join(root, "Library/Application Support/iDroid/desktop-init.rb")); err == nil {
			lds["/System/Library/LaunchAgents/dev.idroid.macos.desktop.plist"] = macDesktopAgentSpec()
		}
	}
	out, err := plist.Marshal(doc, plist.BinaryFormat)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(cachePath, out); err != nil {
		return err
	}
	_ = os.Chmod(cachePath, 0o444)

	ldDir := filepath.Join(root, "System/Library/LaunchDaemons")
	ldOrig := ldDir + ".orig"
	if _, err := os.Stat(ldOrig); os.IsNotExist(err) {
		if info, err := os.Stat(ldDir); err == nil && info.IsDir() {
			if err := os.Rename(ldDir, ldOrig); err != nil {
				return err
			}
		}
	}
	if err := os.RemoveAll(ldDir); err != nil {
		return err
	}
	if err := os.MkdirAll(ldDir, 0o755); err != nil {
		return err
	}
	if lds, ok := doc["LaunchDaemons"].(map[string]any); ok {
		for key, rawJob := range lds {
			if !strings.HasPrefix(key, "/System/Library/LaunchDaemons/") {
				continue
			}
			base := filepath.Base(key)
			if base == "com.apple.mobileactivationd.plist" {
				if origBytes, err := os.ReadFile(filepath.Join(ldOrig, base)); err == nil {
					if err := os.WriteFile(filepath.Join(ldDir, base), origBytes, 0o444); err != nil {
						return err
					}
					continue
				}
			}
			b, err := plist.Marshal(rawJob, plist.XMLFormat)
			if err != nil {
				continue
			}
			if err := os.WriteFile(filepath.Join(ldDir, base), b, 0o444); err != nil {
				return err
			}
		}
	}

	laDir := filepath.Join(root, "System/Library/LaunchAgents")
	laOrig := laDir + ".orig"
	if _, err := os.Stat(laOrig); os.IsNotExist(err) {
		if info, err := os.Stat(laDir); err == nil && info.IsDir() {
			// Re-absorb any plists moved to LaunchAgents.disabled by an earlier build.
			laDis := laDir + ".disabled"
			if disEntries, derr := os.ReadDir(laDis); derr == nil {
				for _, e := range disEntries {
					_ = os.Rename(filepath.Join(laDis, e.Name()), filepath.Join(laDir, e.Name()))
				}
				_ = os.RemoveAll(laDis)
			}
			if err := os.Rename(laDir, laOrig); err != nil {
				return err
			}
		}
	}
	if origEntries, err := os.ReadDir(laOrig); err == nil {
		if err := os.RemoveAll(laDir); err != nil {
			return err
		}
		if err := os.MkdirAll(laDir, 0o755); err != nil {
			return err
		}
		for _, e := range origEntries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".plist") {
				continue
			}
			srcPath := filepath.Join(laOrig, e.Name())
			rawAgent, err := os.ReadFile(srcPath)
			if err != nil {
				continue
			}
			baseLabel := strings.TrimSuffix(e.Name(), ".plist")
			if macDisabledDaemons[baseLabel] || macDisabledAgents[baseLabel] {
				continue
			}
			var job map[string]any
			if _, err := plist.Unmarshal(rawAgent, &job); err != nil || job == nil {
				continue
			}
			label, _ := job["Label"].(string)
			if macDisabledDaemons[label] || macDisabledAgents[label] {
				continue
			}
			if prog := macJobProgram(job); prog != "" {
				if _, err := os.Stat(filepath.Join(root, strings.TrimPrefix(prog, "/"))); err != nil {
					continue
				}
			}
			dstPath := filepath.Join(laDir, e.Name())
			if macCoreAgents[label] || macCoreAgents[baseLabel] {
				if err := os.WriteFile(dstPath, rawAgent, 0o444); err != nil {
					return err
				}
				continue
			}
			delete(job, "RunAtLoad")
			delete(job, "KeepAlive")
			delete(job, "LaunchEvents")
			delete(job, "StartInterval")
			delete(job, "StartCalendarInterval")
			outAgent, err := plist.Marshal(job, plist.XMLFormat)
			if err != nil {
				continue
			}
			if err := os.WriteFile(dstPath, outAgent, 0o444); err != nil {
				return err
			}
		}
	}
	return nil
}

func macDesktopAgentSpec() map[string]any {
	return map[string]any{
		"Label":                  "dev.idroid.macos.desktop",
		"LimitLoadToSessionType": "Aqua",
		"ProcessType":            "Interactive",
		"ProgramArguments":       []string{"/usr/bin/ruby", "/Library/Application Support/iDroid/desktop-init.rb"},
		"KeepAlive":              true,
		"StandardOutPath":        "/dev/null",
		"StandardErrorPath":      "/dev/null",
	}
}

func installMacDesktopAgent(root string) error {
	_ = os.Remove(filepath.Join(root, "Library/LaunchAgents/dev.idroid.macos.desktop.plist"))
	sysAgentPath := filepath.Join(root, "System/Library/LaunchAgents/dev.idroid.macos.desktop.plist")
	if err := os.MkdirAll(filepath.Dir(sysAgentPath), 0o755); err != nil {
		return err
	}
	b, err := plist.Marshal(macDesktopAgentSpec(), plist.XMLFormat)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(sysAgentPath, b); err != nil {
		return err
	}
	return os.Chmod(sysAgentPath, 0o444)
}

// ensureMacFramebufferPrefs sets software cursor + 8-bit BGRA framebuffer keys without
// discarding unrelated preferences already present in each dictionary.
func ensureMacFramebufferPrefs(root string) error {
	for _, p := range []string{
		"Library/Preferences/.GlobalPreferences.plist",
		"private/var/empty/Library/Preferences/.GlobalPreferences.plist",
		"Library/Preferences/com.apple.windowserver.plist",
	} {
		dst := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		dict := map[string]any{}
		raw, err := os.ReadFile(dst)
		if err != nil {
			if !os.IsNotExist(err) {
				return fmt.Errorf("read %s: %w", p, err)
			}
		} else {
			var existing map[string]any
			if _, err := plist.Unmarshal(raw, &existing); err != nil {
				return fmt.Errorf("decode %s: %w", p, err)
			}
			if existing != nil {
				dict = existing
			}
		}
		dict["CAUseSWCursor"] = true
		dict["CAEnableDeepFramebuffer"] = false
		dict["CADeviceUseCIF10"] = false
		b, err := plist.Marshal(dict, plist.BinaryFormat)
		if err != nil {
			return err
		}
		if err := writeFileAtomic(dst, b); err != nil {
			return err
		}
		_ = os.Chmod(dst, 0o644)
	}
	return nil
}

// sealMacSystemFiles strips write bits from regular files on the sealed System volume
// (/System outside /System/Volumes/Data, /usr, /bin, /sbin) so the host OS itself enforces
// read-only backing files alongside ikernel's EROFS checks (directories keep 0755 so the
// app can cleanly reinstall or uninstall).
func sealMacSystemFiles(root string) error {
	dataPrefix := filepath.Join(root, "System/Volumes/Data")
	for _, top := range []string{"System", "usr", "bin", "sbin"} {
		base := filepath.Join(root, top)
		if _, err := os.Lstat(base); err != nil {
			continue
		}
		err := filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if p == dataPrefix {
				return filepath.SkipDir
			}
			if d.Type().IsRegular() {
				if info, ierr := d.Info(); ierr == nil {
					if m := info.Mode().Perm(); m&0o222 != 0 {
						_ = os.Chmod(p, m&^0o222)
					}
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// prepareMacOSData initializes a macOS root extracted from an IPSW so it boots directly to the
// macOS LoginWindow and Aqua desktop for user "darwin" (password "darwin").
func prepareMacOSData(root string) error {
	// Android app processes inherit umask 0077 from Zygote; clear it while creating guest
	// directories and files so non-root macOS daemons and user "darwin" can traverse them.
	oldMask := syscall.Umask(0)
	defer syscall.Umask(oldMask)

	// 1. Seed Data volume templates (/private, /Library, /Users) from SSV.
	tmpl := filepath.Join(root, "System/Library/Templates/Data")
	for _, sub := range []string{"private", "Library", "Users"} {
		src := filepath.Join(tmpl, sub)
		if info, err := os.Stat(src); err == nil && info.IsDir() {
			if err := copyTreeIfMissing(src, filepath.Join(root, sub)); err != nil {
				return fmt.Errorf("seed template %s: %w", sub, err)
			}
		}
	}

	// 2. Directory layout, sticky tmp permissions, and firmlink symlinks.
	dirs := []string{
		".resolve",
		"System/Volumes/Data",
		"System/Volumes/Preboot/Cryptexes/OS",
		"System/Volumes/VM",
		"System/Library/Caches/idroid",
		"System/Library/LaunchAgents",
		"private/tmp",
		"private/var/tmp",
		"private/var/run",
		"private/var/log",
		"private/var/folders",
		"private/var/db/timezone",
		"private/var/db/com.apple.xpc.launchd",
		"private/var/db/dslocal/nodes/Default/users",
		"private/var/root/Library/Preferences",
		"private/var/root/Library/Caches",
		"private/var/empty/Library/Preferences",
		"Users/darwin/Desktop",
		"Users/darwin/Documents",
		"Users/darwin/Downloads",
		"Users/darwin/Library/Preferences",
		"Users/darwin/Library/Caches",
		"Users/Shared",
		"Library/Keychains",
		"Library/LaunchAgents",
		"Library/LaunchDaemons",
		"Library/Preferences/FeatureFlags/Domain",
		"Library/Application Support/iDroid",
		"Volumes",
	}
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			return err
		}
	}
	// launchd refuses plists whose parent hierarchy is group- or world-writable when SIP is engaged.
	for _, d := range []string{"", ".resolve", "System", "System/Library", "System/Library/xpc", "Library", "private", "private/var", "private/var/db", "Users"} {
		_ = os.Chmod(filepath.Join(root, d), 0o755)
	}
	for _, d := range []string{"private/tmp", "private/var/tmp"} {
		_ = os.Chmod(filepath.Join(root, d), 0o777|os.ModeSticky)
	}
	// APFS Data-volume resolver symlink checked by SetupAssistantFramework when probing
	// /.resolve/33/private/var/db/.AppleSetupDone; without it loginwindow loops SetupAssistant.
	resolve33 := filepath.Join(root, ".resolve/33")
	_ = os.Remove(resolve33)
	if err := os.Symlink("..", resolve33); err != nil {
		return err
	}
	setupDone := filepath.Join(root, "private/var/db/.AppleSetupDone")
	if err := os.WriteFile(setupDone, nil, 0o644); err != nil {
		return err
	}
	_ = os.Chmod(setupDone, 0o644)
	tzDir := filepath.Join(root, "private/var/db/timezone")
	_ = os.Remove(filepath.Join(tzDir, "zoneinfo"))
	_ = os.Symlink("/usr/share/zoneinfo.default", filepath.Join(tzDir, "zoneinfo"))
	tz := filepath.Join(tzDir, "localtime")
	_ = os.Remove(tz)
	_ = os.Symlink("/usr/share/zoneinfo/UTC", tz)

	for _, name := range []string{"Users", "Applications", "Library", "private", "opt"} {
		dst := filepath.Join(root, "System/Volumes/Data", name)
		if _, err := os.Lstat(dst); os.IsNotExist(err) {
			if err := os.Symlink("/"+name, dst); err != nil {
				return err
			}
		}
	}

	// 3. Provision local user "darwin" (UID 501, GID 20, password "darwin").
	passwdPath := filepath.Join(root, "private/etc/passwd")
	passwdBytes, _ := os.ReadFile(passwdPath)
	if !strings.Contains(string(passwdBytes), "\ndarwin:") && !strings.HasPrefix(string(passwdBytes), "darwin:") {
		if len(passwdBytes) > 0 && passwdBytes[len(passwdBytes)-1] != '\n' {
			passwdBytes = append(passwdBytes, '\n')
		}
		passwdBytes = append(passwdBytes, []byte("darwin:*:501:20:Darwin:/Users/darwin:/bin/zsh\n")...)
		if err := os.WriteFile(passwdPath, passwdBytes, 0o644); err != nil {
			return err
		}
	}

	sysKeychain := filepath.Join(root, "Library/Keychains/System.keychain")
	if _, err := os.Stat(sysKeychain); os.IsNotExist(err) {
		rootCerts := filepath.Join(root, "System/Library/Keychains/SystemRootCertificates.keychain")
		if _, err := os.Stat(rootCerts); err == nil {
			_ = copyFile(rootCerts, sysKeychain)
			_ = os.Chmod(sysKeychain, 0o644)
		}
	}

	salt := sha256.Sum256([]byte("idroid-macos-darwin-501"))
	const iterations = 40000
	entropy := pbkdf2SHA512([]byte("darwin"), salt[:], iterations, 128)
	shadowBytes, err := plist.Marshal(map[string]any{
		"SALTED-SHA512-PBKDF2": map[string]any{
			"entropy":    entropy,
			"iterations": iterations,
			"salt":       salt[:],
		},
	}, plist.BinaryFormat)
	if err != nil {
		return err
	}
	accountPolicy := []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
		"<plist version=\"1.0\">\n<dict>\n" +
		"\t<key>failedLoginCount</key>\n\t<integer>0</integer>\n" +
		"\t<key>failedLoginTimestamp</key>\n\t<integer>0</integer>\n" +
		"</dict>\n</plist>\n")
	userRec := map[string]any{
		"name":                  []string{"darwin"},
		"realname":              []string{"Darwin"},
		"uid":                   []string{"501"},
		"gid":                   []string{"20"},
		"home":                  []string{"/Users/darwin"},
		"shell":                 []string{"/bin/zsh"},
		"passwd":                []string{"********"},
		"generateduid":          []string{"DAC00501-0000-4000-8000-000000000501"},
		"record_daemon_version": []string{"10070000"},
		"authentication_authority": []string{
			";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2,SRP-RFC5054-4096-SHA512-PBKDF2>",
		},
		"ShadowHashData":    [][]byte{shadowBytes},
		"accountPolicyData": [][]byte{accountPolicy},
	}
	darwinPlist := filepath.Join(root, "private/var/db/dslocal/nodes/Default/users/darwin.plist")
	if err := writePlistIfMissing(darwinPlist, userRec); err != nil {
		return err
	}
	_ = os.Chmod(darwinPlist, 0o600)

	// 4. First-login preferences (seeded only when absent so re-running fwprep data preserves
	// user password, login settings, and Dock customizations), plus repeatable system flags.
	prefsDir := filepath.Join(root, "Users/darwin/Library/Preferences")
	lw := map[string]any{
		"SystemVersionStampAsNumber": 453116160,
		"BuildVersionStampAsNumber":  54595680,
		"SystemVersionStampAsString": "27.2.1",
		"BuildVersionStampAsString":  "26B131",
		"MiniBuddyLaunchedForBuild":  "26B131",
	}
	if err := writePlistIfMissing(filepath.Join(prefsDir, "loginwindow.plist"), lw); err != nil {
		return err
	}
	if err := writePlistIfMissing(filepath.Join(prefsDir, "com.apple.loginwindow.plist"), lw); err != nil {
		return err
	}
	sa := map[string]any{
		"DidSeeAccessibility":         true,
		"DidSeeAppearanceSetup":       true,
		"DidSeeApplePaySetup":         true,
		"DidSeeCloudSetup":            true,
		"DidSeeIntelligence":          true,
		"DidSeePrivacy":               true,
		"DidSeeScreenTime":            true,
		"DidSeeSiriSetup":             true,
		"DidSeeTouchIDSetup":          true,
		"LastSeenBuddyBuildVersion":   "26B131",
		"LastSeenCloudProductVersion": "27.2.1",
		"RunNonInteractive":           true,
	}
	if err := writePlistIfMissing(filepath.Join(prefsDir, "com.apple.SetupAssistant.plist"), sa); err != nil {
		return err
	}

	dockApps := [][2]string{
		{"Terminal", "file:///System/Applications/Utilities/Terminal.app"},
		{"TextEdit", "file:///System/Applications/TextEdit.app"},
		{"Calculator", "file:///System/Applications/Calculator.app"},
		{"Activity Monitor", "file:///System/Applications/Utilities/Activity%20Monitor.app"},
		{"System Settings", "file:///System/Applications/System%20Settings.app"},
	}
	tiles := make([]any, 0, len(dockApps))
	for i, a := range dockApps {
		tiles = append(tiles, map[string]any{
			"GUID":      1000 + i,
			"tile-type": "file-tile",
			"tile-data": map[string]any{
				"file-label": a[0],
				"file-type":  41,
				"file-data":  map[string]any{"_CFURLString": a[1], "_CFURLStringType": 15},
			},
		})
	}
	dock := map[string]any{
		"version":           1,
		"mod-count":         2,
		"loc":               "en_US:US",
		"region":            "US",
		"tilesize":          64,
		"show-recents":      false,
		"persistent-apps":   tiles,
		"persistent-others": []any{},
	}
	dockPlist := filepath.Join(prefsDir, "com.apple.dock.plist")
	if err := writePlistIfMissing(dockPlist, dock); err != nil {
		return err
	}
	_ = os.Chmod(dockPlist, 0o600)

	ffDir := filepath.Join(root, "Library/Preferences/FeatureFlags/Domain")
	if err := writeXMLPlist(filepath.Join(ffDir, "MenuBar.plist"), map[string]any{
		"MenuBarQFA": map[string]any{"Enabled": false},
	}); err != nil {
		return err
	}
	if err := writeXMLPlist(filepath.Join(ffDir, "IconServices.plist"), map[string]any{
		"EnhancedGlass":           map[string]any{"Enabled": false},
		"debug_placeholder_icons": map[string]any{"Enabled": false},
		"interior_debug_content":  map[string]any{"Enabled": false},
	}); err != nil {
		return err
	}
	if err := writeXMLPlist(filepath.Join(ffDir, "NeptuneWallpaper.plist"), map[string]any{
		"one": map[string]any{"Enabled": false},
	}); err != nil {
		return err
	}

	// Software cursor + 8-bit BGRA framebuffer: without CAEnableDeepFramebuffer=false and
	// CADeviceUseCIF10=false, macOS WindowServer composites into 2-plane 10-bit 'b3a8',
	// which ikernel's single-plane framebuffer presenter rejects.
	if err := ensureMacFramebufferPrefs(root); err != nil {
		return err
	}

	// 5. Desktop volume icon, pre-scaled wallpaper, and Aqua backdrop helper.
	icnsSrc := filepath.Join(root, "System/Library/Extensions/IOStorageFamily.kext/Contents/Resources/Internal.icns")
	if _, err := os.Stat(icnsSrc); err == nil {
		for _, dst := range []string{"System/Volumes/Data/.VolumeIcon.icns", ".VolumeIcon.icns"} {
			_ = copyFile(icnsSrc, filepath.Join(root, dst))
			_ = os.Chmod(filepath.Join(root, dst), 0o644)
		}
	}

	wpSrc := filepath.Join(root, "System/Library/Wallpapers/.default/DefaultAerial.jpg")
	wpDst := filepath.Join(root, "Library/Application Support/iDroid/wallpaper.jpg")
	if _, err := os.Stat(wpSrc); err == nil {
		if prescaleWallpaper(wpSrc, wpDst, 2340, 1080) == nil {
			_ = os.Chmod(wpDst, 0o644)
		}
	}

	desktopScript := filepath.Join(root, "Library/Application Support/iDroid/desktop-init.rb")
	if err := os.WriteFile(desktopScript, []byte(macDesktopInitRuby), 0o755); err != nil {
		return err
	}
	_ = os.Chmod(desktopScript, 0o755)

	// Remove postfixsetup shell script job from the Data volume template (not needed in guest).
	_ = os.Remove(filepath.Join(root, "Library/LaunchDaemons/com.apple.postfixsetup.plist"))

	// 6. Prune unavailable hardware/cloud Apple daemons and user LaunchAgents offline,
	// install the desktop backdrop agent atomically, and seal System backing files.
	if err := pruneMacLaunchd(root); err != nil {
		return err
	}
	if err := installMacDesktopAgent(root); err != nil {
		return err
	}
	return sealMacSystemFiles(root)
}

// repairMacOSData upgrades an existing macOS root prepared by an older fwprep in place
// (restoring Data directory permissions clobbered by Android's umask 0077, ensuring
// /.resolve/33, writing shallow-framebuffer preferences, and pruning LaunchAgents).
func repairMacOSData(root string) error {
	oldMask := syscall.Umask(0)
	defer syscall.Umask(oldMask)

	tmpl := filepath.Join(root, "System/Library/Templates/Data")
	for _, sub := range []string{"private", "Library", "Users"} {
		src := filepath.Join(tmpl, sub)
		if info, err := os.Stat(src); err == nil && info.IsDir() {
			_ = filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
				if err != nil || !d.IsDir() {
					return nil
				}
				rel, err := filepath.Rel(src, p)
				if err != nil {
					return nil
				}
				dst := filepath.Join(root, sub, rel)
				if st, serr := os.Stat(dst); serr == nil && st.IsDir() {
					if tinfo, terr := os.Lstat(p); terr == nil {
						_ = os.Chmod(dst, tinfo.Mode().Perm()|0o700)
					}
				}
				return nil
			})
		}
	}

	for _, d := range []string{
		".resolve", "private", "private/etc", "private/var", "private/var/db",
		"private/var/db/timezone", "private/var/run", "private/var/folders",
		"private/var/empty", "private/var/empty/Library", "private/var/empty/Library/Preferences",
		"private/var/log", "private/var/db/com.apple.xpc.launchd",
		"Library", "Library/Keychains", "Library/LaunchAgents", "Library/LaunchDaemons",
		"Library/Preferences", "Library/Preferences/FeatureFlags", "Library/Preferences/FeatureFlags/Domain",
		"Library/Application Support", "Library/Application Support/iDroid",
		"Users", "Users/Shared", "Users/darwin", "Users/darwin/Desktop", "Users/darwin/Documents",
		"Users/darwin/Downloads", "Users/darwin/Library", "Users/darwin/Library/Preferences",
		"Users/darwin/Library/Caches",
	} {
		p := filepath.Join(root, d)
		if err := os.MkdirAll(p, 0o755); err == nil {
			_ = os.Chmod(p, 0o755)
		}
	}
	for _, d := range []string{"private/tmp", "private/var/tmp"} {
		_ = os.Chmod(filepath.Join(root, d), 0o777|os.ModeSticky)
	}
	resolve33 := filepath.Join(root, ".resolve/33")
	_ = os.Remove(resolve33)
	if err := os.Symlink("..", resolve33); err != nil {
		return err
	}
	tzZoneinfo := filepath.Join(root, "private/var/db/timezone/zoneinfo")
	if _, err := os.Lstat(tzZoneinfo); os.IsNotExist(err) {
		_ = os.Symlink("/usr/share/zoneinfo.default", tzZoneinfo)
	}
	setupDone := filepath.Join(root, "private/var/db/.AppleSetupDone")
	if _, err := os.Stat(setupDone); os.IsNotExist(err) {
		_ = os.WriteFile(setupDone, nil, 0o644)
	}
	_ = os.Chmod(setupDone, 0o644)

	if err := ensureMacFramebufferPrefs(root); err != nil {
		return err
	}
	for _, p := range []string{
		"Library/Preferences/FeatureFlags/Domain/MenuBar.plist",
		"Library/Preferences/FeatureFlags/Domain/IconServices.plist",
		"Library/Preferences/FeatureFlags/Domain/NeptuneWallpaper.plist",
		"Library/Application Support/iDroid/wallpaper.jpg",
		"Users/darwin/Library/Preferences/loginwindow.plist",
		"Users/darwin/Library/Preferences/com.apple.loginwindow.plist",
		"Users/darwin/Library/Preferences/com.apple.SetupAssistant.plist",
	} {
		_ = os.Chmod(filepath.Join(root, p), 0o644)
	}
	_ = os.Chmod(filepath.Join(root, "Library/Application Support/iDroid/desktop-init.rb"), 0o755)
	_ = os.Chmod(filepath.Join(root, "private/var/db/dslocal/nodes/Default/users/darwin.plist"), 0o600)
	_ = os.Chmod(filepath.Join(root, "Users/darwin/Library/Preferences/com.apple.dock.plist"), 0o600)

	_ = os.Remove(filepath.Join(root, "Library/LaunchDaemons/com.apple.postfixsetup.plist"))

	if _, err := os.Stat(filepath.Join(root, "System/Library/xpc/launchd.plist")); err == nil {
		if err := pruneMacLaunchd(root); err != nil {
			return err
		}
		if err := installMacDesktopAgent(root); err != nil {
			return err
		}
	}
	return nil
}
