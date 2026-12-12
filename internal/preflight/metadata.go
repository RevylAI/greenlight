package preflight

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// AppMeta holds metadata extracted from project config files.
type AppMeta struct {
	AppName  string
	BundleID string
	Version  string
	Source   string // "app.json", "Info.plist", "pbxproj"
}

// CheckLocalMetadata reads project config files and flags issues that
// would normally require App Store Connect to detect.
func CheckLocalMetadata(projectPath string) ([]Finding, AppMeta) {
	var findings []Finding
	var meta AppMeta

	// Try Expo/React Native first (app.json)
	appJSON := filepath.Join(projectPath, "app.json")
	if data, err := os.ReadFile(appJSON); err == nil {
		f, m := checkAppJSON(data)
		findings = append(findings, f...)
		findings = append(findings, checkExpoPermissionDeclarations(string(data), "app.json")...)
		meta = m
		meta.Source = "app.json"
	}

	// app.config.js/ts/json carry dynamic Expo config (ads modules, per-env
	// plugin lists, etc). They can embed arbitrary JS, so they are never
	// JSON-unmarshaled here — but the permission plugin list and the
	// usage-description strings satisfying it are still plain source text
	// (quoted plugin names, "NS*UsageDescription" keys, plugin-config fields
	// like cameraPermission/locationWhenInUsePermission), so the same
	// cross-reference regex scan that runs on app.json also runs on the raw
	// file contents here.
	for _, name := range []string{"app.config.js", "app.config.ts", "app.config.json"} {
		configPath := filepath.Join(projectPath, name)
		data, err := os.ReadFile(configPath)
		if err != nil {
			continue
		}
		if meta.Source == "" {
			meta.Source = name
		}
		findings = append(findings, checkExpoPermissionDeclarations(string(data), name)...)
	}

	// Try native iOS Info.plist locations
	plistPaths := findInfoPlists(projectPath)
	for _, ppath := range plistPaths {
		if data, err := os.ReadFile(ppath); err == nil {
			f, m := checkInfoPlistLocal(data, ppath, projectPath)
			findings = append(findings, f...)
			if meta.AppName == "" && m.AppName != "" {
				meta.AppName = m.AppName
			}
			if meta.BundleID == "" && m.BundleID != "" {
				meta.BundleID = m.BundleID
			}
			if meta.Version == "" && m.Version != "" {
				meta.Version = m.Version
			}
		}
	}

	// Check for privacy policy file or URL in config
	findings = append(findings, checkPrivacyPolicy(projectPath)...)

	return findings, meta
}

// expoConfig represents the relevant parts of app.json.
type expoConfig struct {
	Expo *struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Version     string `json:"version"`
		IOS         *struct {
			BundleIdentifier string                 `json:"bundleIdentifier"`
			SupportsTablet   *bool                  `json:"supportsTablet"`
			Icon             string                 `json:"icon"`
			InfoPlist        map[string]interface{} `json:"infoPlist"`
			PrivacyManifests interface{}            `json:"privacyManifests"`
		} `json:"ios"`
		Icon    string        `json:"icon"`
		Plugins []interface{} `json:"plugins"`
	} `json:"expo"`
}

func checkAppJSON(data []byte) ([]Finding, AppMeta) {
	var findings []Finding
	var meta AppMeta

	var cfg expoConfig
	if err := json.Unmarshal(data, &cfg); err != nil || cfg.Expo == nil {
		return findings, meta
	}

	expo := cfg.Expo
	meta.AppName = expo.Name
	meta.Version = expo.Version

	if expo.IOS != nil {
		meta.BundleID = expo.IOS.BundleIdentifier
	}

	// Check: app name
	if expo.Name == "" {
		findings = append(findings, Finding{
			Source:    "metadata",
			Severity:  "CRITICAL",
			Guideline: "2.3",
			Title:     "App name is missing in app.json",
			Detail:    "expo.name is empty. An app name is required for submission.",
			Fix:       "Set \"name\" in your app.json expo config.",
			File:      "app.json",
		})
	}

	// Check: description
	if expo.Description == "" {
		findings = append(findings, Finding{
			Source:    "metadata",
			Severity:  "WARN",
			Guideline: "2.3",
			Title:     "App description is missing in app.json",
			Detail:    "expo.description is empty. While not strictly required in app.json, having no description makes it likely you'll forget it in App Store Connect too.",
			Fix:       "Add a \"description\" field in your app.json for reference.",
			File:      "app.json",
		})
	}

	// Check: version
	if expo.Version == "" {
		findings = append(findings, Finding{
			Source:    "metadata",
			Severity:  "CRITICAL",
			Guideline: "2.1",
			Title:     "App version is missing in app.json",
			Detail:    "expo.version is empty. A version string is required.",
			Fix:       "Set \"version\" (e.g. \"1.0.0\") in your app.json.",
			File:      "app.json",
		})
	}

	// Check: bundle identifier
	if expo.IOS != nil {
		if expo.IOS.BundleIdentifier == "" {
			findings = append(findings, Finding{
				Source:    "metadata",
				Severity:  "CRITICAL",
				Guideline: "2.1",
				Title:     "iOS bundle identifier is missing",
				Detail:    "expo.ios.bundleIdentifier is empty. Required for App Store submission.",
				Fix:       "Set \"bundleIdentifier\" under expo.ios (e.g. \"com.company.appname\").",
				File:      "app.json",
			})
		} else {
			// Validate bundle ID format
			bundleIDPattern := regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9]*(\.[a-zA-Z][a-zA-Z0-9]*)+$`)
			if !bundleIDPattern.MatchString(expo.IOS.BundleIdentifier) {
				findings = append(findings, Finding{
					Source:    "metadata",
					Severity:  "WARN",
					Guideline: "2.1",
					Title:     "Bundle identifier format may be invalid",
					Detail:    "\"" + expo.IOS.BundleIdentifier + "\" — bundle IDs should be reverse-domain notation (e.g. com.company.app).",
					Fix:       "Use reverse-domain notation with only letters, numbers, and dots.",
					File:      "app.json",
				})
			}
		}

		// Check: app icon
		icon := expo.IOS.Icon
		if icon == "" {
			icon = expo.Icon
		}
		if icon == "" {
			findings = append(findings, Finding{
				Source:    "metadata",
				Severity:  "CRITICAL",
				Guideline: "2.3",
				Title:     "No app icon configured",
				Detail:    "Neither expo.ios.icon nor expo.icon is set. An app icon is required.",
				Fix:       "Set \"icon\" in your app.json to a 1024x1024 PNG image path.",
				File:      "app.json",
			})
		}
		// Check: vague purpose strings in infoPlist
		if expo.IOS.InfoPlist != nil {
			vaguePurposeRe := regexp.MustCompile(`(?i)^(camera needed|location needed|microphone needed|photo access|access needed|needed|required|for the app|to function|for functionality)\.?$`)
			shortPurposeMinLen := 20 // Purpose strings should explain WHY, not just WHAT
			purposeKeys := []string{
				"NSCameraUsageDescription",
				"NSMicrophoneUsageDescription",
				"NSPhotoLibraryUsageDescription",
				"NSLocationWhenInUseUsageDescription",
				"NSLocationAlwaysUsageDescription",
				"NSUserTrackingUsageDescription",
				"NSFaceIDUsageDescription",
				"NSContactsUsageDescription",
				"NSCalendarsUsageDescription",
				"NSHealthShareUsageDescription",
				"NSBluetoothAlwaysUsageDescription",
				"NSMotionUsageDescription",
			}
			for _, key := range purposeKeys {
				if val, ok := expo.IOS.InfoPlist[key]; ok {
					if str, ok := val.(string); ok {
						if vaguePurposeRe.MatchString(str) || len(str) < shortPurposeMinLen {
							findings = append(findings, Finding{
								Source:    "metadata",
								Severity:  "WARN",
								Guideline: "5.1.1",
								Title:     "Vague permission purpose string: " + key,
								Detail:    "\"" + str + "\" is too vague. Apple requires specific, user-facing descriptions explaining why your app needs this permission.",
								Fix:       "Rewrite the purpose string to explain specifically why your app needs this permission and how the data will be used.",
								File:      "app.json",
							})
						}
					}
				}
			}
		}

	} else {
		findings = append(findings, Finding{
			Source:    "metadata",
			Severity:  "WARN",
			Guideline: "2.1",
			Title:     "No iOS configuration in app.json",
			Detail:    "expo.ios section is missing. iOS-specific settings are needed for App Store submission.",
			Fix:       "Add an \"ios\" section to your expo config with at least bundleIdentifier and icon.",
			File:      "app.json",
		})
	}

	return findings, meta
}

// expoPermissionSpec cross-references one iOS permission category against the
// Expo plugins/packages that gate it and the two independent ways Expo lets a
// developer satisfy its usage-description requirement: a plain
// expo.ios.infoPlist "NS*UsageDescription" key, or the permission message
// passed straight into the plugin's own config tuple (e.g.
// ["expo-camera", {"cameraPermission": "..."}]), which Expo's prebuild writes
// into Info.plist at build time without ever appearing under infoPlist in
// source. A static scan that only looks for the infoPlist form (as the native
// Info.plist checks in this package and in internal/codescan do) flags every
// app using the plugin-config form as "missing" even though it is fully
// compliant — so both forms count as "declared" here, and only an app with
// neither is flagged.
type expoPermissionSpec struct {
	name          string   // human-readable permission name for the finding title
	moduleNames   []string // Expo plugin / npm package names that signal the permission is used
	infoPlistKeys []string // expo.ios.infoPlist / Info.plist NS*UsageDescription key(s) that satisfy it
	pluginFields  []string // plugin-config field name(s) that also satisfy it
}

var expoPermissionSpecs = []expoPermissionSpec{
	{
		name:          "Camera",
		moduleNames:   []string{"expo-camera", "expo-barcode-scanner", "react-native-vision-camera"},
		infoPlistKeys: []string{"NSCameraUsageDescription"},
		pluginFields:  []string{"cameraPermission"},
	},
	{
		// expo-av / expo-audio cover playback as well as recording, and
		// playback-only use (the common case) never needs
		// NSMicrophoneUsageDescription — including them here produced real
		// false positives against portfolio apps that only play audio
		// (done/mobile/ayah, done/mobile/vertex), so only the unambiguously
		// recording-only module triggers this one.
		name:          "Microphone",
		moduleNames:   []string{"expo-speech-recognition"},
		infoPlistKeys: []string{"NSMicrophoneUsageDescription"},
		pluginFields:  []string{"microphonePermission"},
	},
	{
		name:          "Photo Library",
		moduleNames:   []string{"expo-image-picker", "expo-media-library"},
		infoPlistKeys: []string{"NSPhotoLibraryUsageDescription", "NSPhotoLibraryAddUsageDescription"},
		pluginFields:  []string{"photosPermission", "savePhotosPermission"},
	},
	{
		name:          "Location",
		moduleNames:   []string{"expo-location"},
		infoPlistKeys: []string{"NSLocationWhenInUseUsageDescription", "NSLocationAlwaysAndWhenInUseUsageDescription", "NSLocationAlwaysUsageDescription"},
		pluginFields:  []string{"locationWhenInUsePermission", "locationAlwaysAndWhenInUsePermission", "locationAlwaysPermission"},
	},
	{
		name:          "Contacts",
		moduleNames:   []string{"expo-contacts"},
		infoPlistKeys: []string{"NSContactsUsageDescription"},
		pluginFields:  []string{"contactsPermission"},
	},
	{
		name:          "Calendar",
		moduleNames:   []string{"expo-calendar"},
		infoPlistKeys: []string{"NSCalendarsUsageDescription", "NSCalendarsFullAccessUsageDescription", "NSCalendarsWriteOnlyAccessUsageDescription"},
		pluginFields:  []string{"calendarPermission"},
	},
	{
		name:          "Reminders",
		moduleNames:   []string{"expo-calendar"},
		infoPlistKeys: []string{"NSRemindersUsageDescription", "NSRemindersFullAccessUsageDescription"},
		pluginFields:  []string{"remindersPermission"},
	},
	{
		name:          "Apple Health",
		moduleNames:   []string{"react-native-health", "expo-health-connect"},
		infoPlistKeys: []string{"NSHealthShareUsageDescription", "NSHealthUpdateUsageDescription", "NSHealthClinicalHealthRecordsShareUsageDescription"},
		pluginFields:  []string{"healthSharePermission", "healthUpdatePermission", "healthClinicalHealthRecordsShareUsagePermission"},
	},
	{
		name:          "App Tracking Transparency",
		moduleNames:   []string{"expo-tracking-transparency"},
		infoPlistKeys: []string{"NSUserTrackingUsageDescription"},
		pluginFields:  []string{"userTrackingPermission"},
	},
	{
		name:          "Motion & Fitness",
		moduleNames:   []string{"expo-sensors"},
		infoPlistKeys: []string{"NSMotionUsageDescription"},
		pluginFields:  []string{"motionPermission"},
	},
	{
		name:          "Bluetooth",
		moduleNames:   []string{"react-native-ble-plx", "react-native-ble-manager"},
		infoPlistKeys: []string{"NSBluetoothAlwaysUsageDescription", "NSBluetoothPeripheralUsageDescription"},
		pluginFields:  []string{"bluetoothAlwaysPermission", "bluetoothPeripheralPermission"},
	},
	{
		name:          "Face ID",
		moduleNames:   []string{"expo-local-authentication"},
		infoPlistKeys: []string{"NSFaceIDUsageDescription"},
		pluginFields:  []string{"faceIDPermission"},
	},
	{
		name:          "Speech Recognition",
		moduleNames:   []string{"expo-speech-recognition", "@react-native-voice/voice"},
		infoPlistKeys: []string{"NSSpeechRecognitionUsageDescription"},
		pluginFields:  []string{"speechRecognitionPermission"},
	},
}

// moduleNameRE caches the compiled "is this module name referenced as a
// quoted string literal" regex per module so repeated calls across app.json /
// app.config.js / app.config.ts don't recompile it.
var moduleNameRE = map[string]*regexp.Regexp{}

func moduleReferenced(content, name string) bool {
	re, ok := moduleNameRE[name]
	if !ok {
		re = regexp.MustCompile(`["']` + regexp.QuoteMeta(name) + `["']`)
		moduleNameRE[name] = re
	}
	return re.MatchString(content)
}

// pluginFieldRE caches the compiled "is this plugin config field assigned a
// string value" regex per field name.
var pluginFieldRE = map[string]*regexp.Regexp{}

func pluginFieldAssigned(content, field string) bool {
	re, ok := pluginFieldRE[field]
	if !ok {
		// Matches both JSON ("cameraPermission": "...") and JS object
		// (cameraPermission: "...") shapes; requires a non-empty string so a
		// field explicitly set to false/"" (the app opting out, as Wearday
		// does for microphonePermission: false) does not count as declared.
		re = regexp.MustCompile(`["']?` + regexp.QuoteMeta(field) + `["']?\s*:\s*["'][^"']+["']`)
		pluginFieldRE[field] = re
	}
	return re.MatchString(content)
}

// checkExpoPermissionDeclarations cross-references every permission-gated
// Expo plugin or native package referenced in an Expo config file against the
// usage-description evidence that would satisfy Apple's 5.1.1 requirement for
// it. It is the Expo-config analogue of internal/codescan's PlistKeyRule,
// which only ever inspects a native Info.plist and only checks a key that is
// already present for being empty — it has no way to notice a permission
// plugin that was added with no usage-description string anywhere at all,
// which is exactly the gap this closes for Expo-managed apps (app.json,
// app.config.js, app.config.ts).
func checkExpoPermissionDeclarations(content, relPath string) []Finding {
	var findings []Finding
	reported := map[string]bool{} // de-dupe: two moduleNames can map to the same permission name
	for _, spec := range expoPermissionSpecs {
		if reported[spec.name] {
			continue
		}

		var matchedModule string
		for _, mod := range spec.moduleNames {
			if moduleReferenced(content, mod) {
				matchedModule = mod
				break
			}
		}
		if matchedModule == "" {
			continue
		}

		declared := false
		for _, key := range spec.infoPlistKeys {
			if strings.Contains(content, key) {
				declared = true
				break
			}
		}
		if !declared {
			for _, field := range spec.pluginFields {
				if pluginFieldAssigned(content, field) {
					declared = true
					break
				}
			}
		}
		if declared {
			continue
		}

		reported[spec.name] = true
		findings = append(findings, Finding{
			Source:    "metadata",
			Severity:  "CRITICAL",
			Guideline: "5.1.1",
			Title:     fmt.Sprintf("%s permission used but undeclared: %s", spec.name, matchedModule),
			Detail: fmt.Sprintf(
				"%q is referenced in %s, but none of its usage-description keys (%s) appear under expo.ios.infoPlist, and none of the plugin's own permission-message fields (%s) are set. iOS terminates the app the instant the permission API is called without a declared purpose string — a runtime crash, not a soft denial — and App Review hits it on the exact flow the string was supposed to cover.",
				matchedModule, relPath, strings.Join(spec.infoPlistKeys, ", "), strings.Join(spec.pluginFields, ", "),
			),
			Fix: fmt.Sprintf(
				"Add one of %s under expo.ios.infoPlist in app.json, or pass the permission message directly in %q's own plugin config (e.g. [\"%s\", {\"%s\": \"...\"}]).",
				strings.Join(spec.infoPlistKeys, ", "), matchedModule, matchedModule, spec.pluginFields[0],
			),
			File: relPath,
		})
	}
	return findings
}

func checkInfoPlistLocal(data []byte, plistPath, projectPath string) ([]Finding, AppMeta) {
	var findings []Finding
	var meta AppMeta

	content := string(data)
	relPath, _ := filepath.Rel(projectPath, plistPath)

	// Extract app name
	nameRe := regexp.MustCompile(`CFBundleDisplayName</key>\s*<string>([^<]*)</string>`)
	if m := nameRe.FindStringSubmatch(content); len(m) > 1 {
		meta.AppName = m[1]
	}

	// Extract bundle ID
	bundleRe := regexp.MustCompile(`CFBundleIdentifier</key>\s*<string>([^<]*)</string>`)
	if m := bundleRe.FindStringSubmatch(content); len(m) > 1 {
		meta.BundleID = m[1]
	}

	// Extract version
	versionRe := regexp.MustCompile(`CFBundleShortVersionString</key>\s*<string>([^<]*)</string>`)
	if m := versionRe.FindStringSubmatch(content); len(m) > 1 {
		meta.Version = m[1]
	}

	// Check for missing CFBundleDisplayName
	if !strings.Contains(content, "CFBundleDisplayName") {
		findings = append(findings, Finding{
			Source:    "metadata",
			Severity:  "WARN",
			Guideline: "2.3",
			Title:     "CFBundleDisplayName missing from Info.plist",
			Detail:    "The display name shown under the app icon is not set.",
			Fix:       "Add CFBundleDisplayName to your Info.plist.",
			File:      relPath,
		})
	}

	// Check for empty or template values
	templateValues := []string{"$(PRODUCT_NAME)", "$(PRODUCT_BUNDLE_IDENTIFIER)", "YOUR_"}
	for _, tmpl := range templateValues {
		if strings.Contains(content, tmpl) {
			// This is fine for Xcode projects (build-time substitution)
			// Only flag if it looks like an unreplaced placeholder
			if strings.Contains(tmpl, "YOUR_") {
				findings = append(findings, Finding{
					Source:    "metadata",
					Severity:  "WARN",
					Guideline: "2.1",
					Title:     "Info.plist contains placeholder value: " + tmpl,
					Detail:    "Unreplaced template values will cause submission issues.",
					Fix:       "Replace placeholder values with actual configuration.",
					File:      relPath,
				})
			}
		}
	}

	// Check purpose strings quality
	purposeStrings := map[string]string{
		"NSCameraUsageDescription":            "Camera",
		"NSMicrophoneUsageDescription":        "Microphone",
		"NSPhotoLibraryUsageDescription":      "Photo Library",
		"NSLocationWhenInUseUsageDescription": "Location",
		"NSLocationAlwaysUsageDescription":    "Location (Always)",
		"NSUserTrackingUsageDescription":      "User Tracking",
		"NSFaceIDUsageDescription":            "Face ID",
		"NSContactsUsageDescription":          "Contacts",
		"NSCalendarsUsageDescription":         "Calendars",
		"NSHealthShareUsageDescription":       "HealthKit",
		"NSBluetoothAlwaysUsageDescription":   "Bluetooth",
	}

	for key, name := range purposeStrings {
		if strings.Contains(content, key) {
			emptyRe := regexp.MustCompile(key + `</key>\s*<string>\s*</string>`)
			if emptyRe.MatchString(content) {
				findings = append(findings, Finding{
					Source:    "metadata",
					Severity:  "CRITICAL",
					Guideline: "5.1.1",
					Title:     name + " purpose string is empty in Info.plist",
					Detail:    key + " is declared but has no description. Apple will reject this.",
					Fix:       "Add a specific, user-facing description for why your app needs " + name + " access.",
					File:      relPath,
				})
			}
		}
	}

	return findings, meta
}

func findInfoPlists(projectPath string) []string {
	var results []string
	skipDirs := map[string]bool{
		"node_modules": true, ".git": true, "Pods": true,
		"build": true, "dist": true, ".expo": true,
		"DerivedData": true, "vendor": true,
	}

	filepath.Walk(projectPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			if skipDirs[info.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.ToLower(info.Name()) == "info.plist" {
			// Skip test/example plists
			rel, _ := filepath.Rel(projectPath, path)
			lower := strings.ToLower(rel)
			if !strings.Contains(lower, "test") && !strings.Contains(lower, "example") {
				results = append(results, path)
			}
		}
		return nil
	})

	return results
}

func checkPrivacyPolicy(projectPath string) []Finding {
	var findings []Finding

	// Check app.json for privacy policy
	appJSON := filepath.Join(projectPath, "app.json")
	if data, err := os.ReadFile(appJSON); err == nil {
		content := string(data)
		// Expo doesn't have a direct privacyPolicy field, but check for it in plugins or extra
		hasPrivacyURL := strings.Contains(content, "privacyPolicyUrl") ||
			strings.Contains(content, "privacy_policy") ||
			strings.Contains(content, "privacyUrl")

		if !hasPrivacyURL {
			findings = append(findings, Finding{
				Source:    "metadata",
				Severity:  "WARN",
				Guideline: "5.1.1",
				Title:     "No privacy policy URL found in project config",
				Detail:    "A privacy policy URL is required for App Store submission. It wasn't found in app.json. You'll need to set it in App Store Connect.",
				Fix:       "Create a privacy policy page and add the URL in App Store Connect → App Information.",
			})
		}
	}

	return findings
}
