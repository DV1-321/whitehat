package assess

import (
	"sort"

	"whitehat/internal/snapshot"
)

// Phones' updaters.
//
// whitehat installs nothing on a phone: its collector only reads, over a
// cable the owner plugs in. What updates a phone's apps is the store that
// installed each one, so the Settings page counts the apps by their installer
// and says where in each store automatic updates are switched on.

// PhoneStore is one source of a phone's installed apps.
type PhoneStore struct {
	Name string // the store or way, in words
	Apps int
	How  string // how the owner keeps these apps updated
}

// androidOtherStores are stores whitehat does not count as checked ones
// (androidStores), and that do update the apps they installed.
var androidOtherStores = map[string]string{
	"org.fdroid.fdroid":         "F-Droid",
	"org.fdroid.basic":          "F-Droid",
	"com.looker.droidify":       "F-Droid (Droid-ify)",
	"com.machiav3lli.fdroid":    "F-Droid (Neo Store)",
	"com.aurora.store":          "Aurora Store",
	"com.amazon.venezia":        "Amazon Appstore",
	"com.huawei.appmarket":      "Huawei AppGallery",
	"com.xiaomi.mipicks":        "Xiaomi GetApps",
	"com.heytap.market":         "the OPPO App Market",
	"com.oneplus.backuprestore": "phone-to-phone copy",
}

// phoneHow says where each store switches on automatic updates.
var phoneHow = map[string]string{
	"Google Play":         "In the Play Store: your picture at the top, Settings, Network preferences, Auto-update apps.",
	"Galaxy Store":        "In the Galaxy Store: Menu, the gear (Settings), Auto update apps.",
	"F-Droid":             "In F-Droid's Settings, under Updates, switch on installing updates automatically.",
	"Aurora Store":        "In Aurora Store's Settings, switch on automatic updates.",
	"Amazon Appstore":     "In the Amazon Appstore's Settings, switch on automatic updates.",
	"the maker's setup":   "These came with the phone. The phone's store updates most of them, and the phone's own system updates (Settings, Software update or System update) bring the rest.",
	"phone-to-phone copy": "These were copied from an older phone. The store each first came from usually updates it; open it there once if it does not.",
	"work profile setup":  "Your work's device management updates these.",
}

// PhoneStores counts the apps installed on an Android phone (those not built
// into it) by what installed them, the largest first. It reads the snapshot
// only.
func PhoneStores(s *snapshot.Snapshot) []PhoneStore {
	if s == nil || s.Platform != "android" {
		return nil
	}
	n := map[string]int{}
	for _, installer := range androidInstalled(s) {
		name := ""
		switch {
		case installer == "":
			name = "no installer recorded"
		case androidFiles[installer]:
			name = "app files someone opened"
		case androidStores[installer] != "":
			name = androidStores[installer]
		case androidOtherStores[installer] != "":
			name = androidOtherStores[installer]
		default:
			name = "other installers"
		}
		n[name]++
	}
	out := make([]PhoneStore, 0, len(n))
	for name, apps := range n {
		how := phoneHow[name]
		switch {
		case how != "":
		case name == "other installers":
			how = "Each is updated, if at all, by the app that installed it. Install them from a store instead where you can."
		case name == "F-Droid (Droid-ify)" || name == "F-Droid (Neo Store)" || name == "Huawei AppGallery" || name == "Xiaomi GetApps" || name == "the OPPO App Market":
			how = "In that store's Settings, switch on automatic updates."
		default:
			how = "Nothing updates these by itself. Update each from where it came, or install it again from a store."
		}
		out = append(out, PhoneStore{Name: name, Apps: apps, How: how})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Apps != out[j].Apps {
			return out[i].Apps > out[j].Apps
		}
		return out[i].Name < out[j].Name
	})
	return out
}
