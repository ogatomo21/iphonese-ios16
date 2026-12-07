#!/bin/bash

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "Enter your sudo password when prompted to"
sudo -v || exit 1

rm -rf "work"
rm -rf "tmp1"
rm -rf "tmp2"
rm -rf "tmp3"
set -euo pipefail

echo "iPhone SE 1 IPSW builder for iOS 16.1"

# Bootstrap the tools used by this builder.
setup_tools() (
    if ! command -v python3 >/dev/null 2>&1; then
        echo "python3 is required for the audio driver port (patchsrc/audioport). Install it, then re-run." >&2
        exit 1
    fi
    mkdir -p bin
    if [[ ! -x bin/iBootpatch2 ]]; then
        git clone https://github.com/crystall1nedev/ipad6-ipados18 -b ssv-patch
        cd ipad6-ipados18
        make
        cp -v iBootpatch2 ../bin/iBootpatch2
        cd ..
        rm -rf "ipad6-ipados18"
    fi

    local scratch arch tool source
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/se1-tools.XXXXXX")
    trap 'rm -rf -- "$scratch"' EXIT

    download_tool() {
        local name="$1" url="$2"
        [[ ! -x "bin/$name" ]] || return 0
        curl -fL --retry 3 -o "$scratch/$name" "$url"
        install -m 0755 "$scratch/$name" "bin/$name"
    }

    arch=$(uname -m)
    download_tool img4 https://github.com/LukeZGD/Legacy-iOS-Kit/raw/refs/heads/main/bin/macos/img4
    download_tool ldid "https://github.com/ProcursusTeam/ldid/releases/download/v2.1.5-procursus7/ldid_macosx_$arch"
    download_tool trustcache "https://github.com/CRKatri/trustcache/releases/download/v2.0/trustcache_macos_$arch"
    download_tool Kernel64Patcher https://github.com/edwin170/downr1n/raw/refs/heads/main/binaries/Darwin/Kernel64Patcher
    download_tool KPlooshFinder https://github.com/LukeZGD/Legacy-iOS-Kit/raw/refs/heads/main/bin/macos/KPlooshFinder

    if [[ ! -x bin/kerneldiff2 ]]; then
        curl -fL --retry 3 -o "$scratch/kerneldiff.c" https://gist.githubusercontent.com/pwnerblu/46021f9d633d579bf9e950f66679e37c/raw/93fc81591cfb4b04b5fab13144f68d877a42769d/kerneldiff.c
        gcc "$scratch/kerneldiff.c" -o "$scratch/kerneldiff2"
        install -m 0755 "$scratch/kerneldiff2" bin/kerneldiff2
    fi
    if [[ ! -x bin/lzfse ]]; then
        git clone https://github.com/lzfse/lzfse "$scratch/lzfse-src"
        make -C "$scratch/lzfse-src" install INSTALL_PREFIX="$scratch/lzfse-install"
        install -m 0755 "$scratch/lzfse-install/bin/lzfse" bin/lzfse
        rm -rf "$scratch/lzfse-src" "$scratch/lzfse-install"
    fi
    if [[ ! -x bin/apfs-tool ]]; then
        git clone https://github.com/LukeZGD/libdmg-apfs "$scratch/libdmg-apfs"
        make -C "$scratch/libdmg-apfs"
        install -m 0755 "$scratch/libdmg-apfs/build/apfs-tool" bin/apfs-tool
    fi
    if [[ ! -x bin/restored_external64_patcher ]]; then
        git clone --recursive https://github.com/iSuns9/restored_external64patcher "$scratch/restored_external64patcher"
        make -C "$scratch/restored_external64patcher"
        install -m 0755 "$scratch/restored_external64patcher/restored_external64_patcher" bin/restored_external64_patcher
    fi

    for source in patchsrc/*.c; do
        tool=${source##*/}
        tool=${tool%.c}
        case "$tool" in
            sepfix) continue ;;
            backboardhax) tool=backboarddpatcher ;;
        esac
        gcc -O2 "$source" -o "$scratch/$tool"
        install -m 0755 "$scratch/$tool" "bin/$tool"
    done
)

setup_tools

echo "Which iOS version would you like to make custom IPSW for?"
echo "1. iOS 16.1"
echo "2. iOS 16.2"
echo "3. iOS 16.3"
echo "4. iOS 16.4"
echo "5. iOS 16.5"
echo "6. iOS 16.6"
read -p "Please input an option (1-6): " option_se_version

SE_IPSW="iPhone_4.0_64bit_15.8.8_19H422_Restore.ipsw"
if [[ $option_se_version == 1 ]]; then
    CUSTOM_IPSW="iPhone_4.0_64bit_16.1_20B82_Restore.ipsw"
    IPAD_IPSW="iPad_64bit_TouchID_ASTC_16.1_20B82_Restore.ipsw"
    IPHONE_IPSW="iPhone_4.7_P3_16.1_20B82_Restore.ipsw"
    FS_NAME_IPHONE="078-65562-105.dmg"
    CRYPTEX_NAME_IPHONE="078-65022-105.dmg"
    FS_NAME_IPAD="078-65701-105.dmg"
    CRYPTEX_OS_NAME_IPAD="078-64804-105.dmg"
    CRYPTEX_APP_NAME_IPAD="078-64825-107.dmg"
    RAMDISK_NAME="078-64668-109.dmg"
    VERS="16.1"
    BUILD="20B82"
elif [[ $option_se_version == 2 ]]; then
    CUSTOM_IPSW="iPhone_4.0_64bit_16.2_20C65_Restore.ipsw"
    IPAD_IPSW="iPad_64bit_TouchID_ASTC_16.2_20C65_Restore.ipsw"
    IPHONE_IPSW="iPhone_4.7_P3_16.2_20C65_Restore.ipsw"
    FS_NAME_IPHONE="078-98195-079.dmg"
    CRYPTEX_NAME_IPHONE="078-98222-081.dmg"
    FS_NAME_IPAD="078-98418-079.dmg"
    CRYPTEX_OS_NAME_IPAD="078-98595-081.dmg"
    CRYPTEX_APP_NAME_IPAD="078-98778-084.dmg"
    RAMDISK_NAME="078-98268-085.dmg"
    VERS="16.2"
    BUILD="20C65"
elif [[ $option_se_version == 3 ]]; then
    CUSTOM_IPSW="iPhone_4.0_64bit_16.3_20D47_Restore.ipsw"
    IPAD_IPSW="iPad_64bit_TouchID_ASTC_16.3_20D47_Restore.ipsw"
    IPHONE_IPSW="iPhone_4.7_P3_16.3_20D47_Restore.ipsw"
    FS_NAME_IPHONE="098-25065-056.dmg"
    CRYPTEX_NAME_IPHONE="098-24286-063.dmg"
    FS_NAME_IPAD="098-25292-057.dmg"
    CRYPTEX_OS_NAME_IPAD="098-25235-063.dmg"
    CRYPTEX_APP_NAME_IPAD="098-24753-064.dmg"
    RAMDISK_NAME="098-24771-064.dmg"
    VERS="16.3"
    BUILD="20D47"
elif [[ $option_se_version == 4 ]]; then
    CUSTOM_IPSW="iPhone_4.0_64bit_16.4_20E247_Restore.ipsw"
    IPAD_IPSW="iPad_64bit_TouchID_ASTC_16.4_20E246_Restore.ipsw"
    IPHONE_IPSW="iPhone_4.7_P3_16.4_20E247_Restore.ipsw"
    FS_NAME_IPHONE="078-43336-268.dmg"
    CRYPTEX_NAME_IPHONE="078-43326-284.dmg"
    FS_NAME_IPAD="078-23717-320.dmg"
    CRYPTEX_OS_NAME_IPAD="078-23818-344.dmg"
    CRYPTEX_APP_NAME_IPAD="078-23664-378.dmg"
    RAMDISK_NAME="078-23800-378.dmg"
    VERS="16.4"
    BUILD="20E247"
elif [[ $option_se_version == 5 ]]; then
    CUSTOM_IPSW="iPhone_4.0_64bit_16.5_20F66_Restore.ipsw"
    IPAD_IPSW="iPad_64bit_TouchID_ASTC_16.5_20F66_Restore.ipsw"
    IPHONE_IPSW="iPhone_4.7_P3_16.5_20F66_Restore.ipsw"
    FS_NAME_IPHONE="096-04255-077.dmg"
    CRYPTEX_NAME_IPHONE="096-03515-078.dmg"
    FS_NAME_IPAD="096-04148-077.dmg"
    CRYPTEX_OS_NAME_IPAD="096-04348-078.dmg"
    CRYPTEX_APP_NAME_IPAD="096-03536-083.dmg"
    RAMDISK_NAME="096-03566-084.dmg"
    VERS="16.5"
    BUILD="20F66"
elif [[ $option_se_version == 6 ]]; then
    CUSTOM_IPSW="iPhone_4.0_64bit_16.6_20G75_Restore.ipsw"
    IPAD_IPSW="iPad_64bit_TouchID_ASTC_16.6_20G75_Restore.ipsw"
    IPHONE_IPSW="iPhone_4.7_P3_16.6_20G75_Restore.ipsw"
    FS_NAME_IPHONE="096-57051-079.dmg"
    CRYPTEX_NAME_IPHONE="096-56798-079.dmg"
    FS_NAME_IPAD="096-56598-079.dmg"
    CRYPTEX_OS_NAME_IPAD="096-57766-079.dmg"
    CRYPTEX_APP_NAME_IPAD="096-57613-080.dmg"
    RAMDISK_NAME="096-57758-079.dmg"
    VERS="16.6"
    BUILD="20G75"
fi

if [[ ! -f $IPHONE_IPSW ]]; then
    echo "iPhone 8 iOS $VERS IPSW does not exist in the script directory!"
    exit 1
elif [[ ! -f $IPAD_IPSW ]]; then
    echo "iPad 5 iOS $VERS IPSW does not exist in the script directory!"
    exit 1
elif [[ ! -f $SE_IPSW ]]; then
    echo "iPhone SE iOS 15.8.8 IPSW does not exist in the script directory!"
    exit 1
fi

if [[ -f $CUSTOM_IPSW ]]; then
    echo "Custom iPhone SE iOS 16.1 IPSW already exists"
    echo "Tether restore this IPSW with turdus merula: https://sep.lol"
    exit 0
else
    echo "Custom restore IPSW does not exist, creating a new one"
fi

unzip $SE_IPSW -d tmp1
# Samsung (N69u / S8000) units panic in Wi-Fi reset recovery on iOS 16
# ("WiFi Dext Crash Recovery during Reset", issue #13): their stock
# device tree lacks the apcie reset/power properties the TSMC (N69)
# tree has. Align them before anything else consumes tmp1.
# See patchsrc/dtpatch.py for what is changed and why. The N69 tree
# is not touched.
python3 patchsrc/dtpatch.py tmp1/Firmware/all_flash/DeviceTree.n69uap.im4p tmp1/Firmware/all_flash/DeviceTree.n69uap.patched.im4p
mv tmp1/Firmware/all_flash/DeviceTree.n69uap.patched.im4p tmp1/Firmware/all_flash/DeviceTree.n69uap.im4p
unzip $IPHONE_IPSW -d tmp2
# Keep tmp2/$CRYPTEX_NAME_IPHONE: the iPhone-only framework step
# below extracts five frameworks from its dyld cache.
mkdir -p work
./bin/img4 -i tmp2/Firmware/$FS_NAME_IPHONE.trustcache -o work/trustcache.raw
curl -L -o work/template.dmg https://github.com/pwnerblu/extra-resources-ipad1/releases/download/1.0/template.dmg
hdiutil resize -size 12000m work/template.dmg
hdiutil attach tmp1/098-68807-067.dmg -mountpoint rootfs15
hdiutil attach tmp2/$FS_NAME_IPHONE -mountpoint rootfs16base
sudo hdiutil attach work/template.dmg -mountpoint rootfs16
sudo diskutil enableOwnership rootfs16
sudo mount -urw rootfs16
sudo rsync -a rootfs16base/ rootfs16
hdiutil detach rootfs16base
rm -rf tmp2/078-65562-105.dmg
sudo find rootfs15 -iregex '.*n69.*' -type f -exec /bin/sh -c 'dirname="$(echo "{}" | sed -E '\''s|^rootfs15(/.+)/.+$|\1|'\'')"; filename="$(echo "{}" | sed -E '\''s|rootfs15/.+/(.+)$|\1|'\'')"; mkdir -p "rootfs16/${dirname}"; cp -anv "{}" "rootfs16/${dirname}/${filename}";' \;
sudo cp -av rootfs15/usr/share/firmware/wifi/* rootfs16/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/Firmware
hdiutil detach rootfs15
rm -rf tmp1/098-68807-067.dmg

# Replace only the poster provider override; preserve the SE's other jetsam limits.
jetsam_dir="rootfs16/System/Library/LaunchDaemons"
poster_provider_key='Version4.Extension.Override.com\.apple\.posterkit\.provider'
poster_provider_limits=$(plutil -extract "$poster_provider_key" xml1 -expect dictionary -o - \
    "$jetsam_dir/com.apple.jetsamproperties.D20.plist")
for model in N69 N69u; do
    sudo plutil -replace "$poster_provider_key" -xml "$poster_provider_limits" \
        "$jetsam_dir/com.apple.jetsamproperties.$model.plist"
done

# Change the screen-class filter without renaming bundles or animation assets.
wallpaper_dir="rootfs16/Library/Wallpaper/Collections"
sudo plutil -replace logicalScreenClass -string '320w-568h@2x~iphone' \
    "$wallpaper_dir/iOS_16~iphone.wallpaperCollection/Wallpapers/7400.WWDC_2022-375w-667h@2x~iphone.wallpaper/Wallpaper.plist" \
    "$wallpaper_dir/Clownfish~iphone.wallpaperCollection/Wallpapers/7420.Clownfish-375w-667h@2x~iphone.wallpaper/Wallpaper.plist"

./bin/ldid -e rootfs16/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/com.apple.DriverKit-AppleBCMWLAN > work/ents.plist
./bin/wlanhax rootfs16/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/com.apple.DriverKit-AppleBCMWLAN work/dext.patch
./bin/ldid -Swork/ents.plist work/dext.patch
sudo cp -v work/dext.patch rootfs16/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/com.apple.DriverKit-AppleBCMWLAN
sudo chmod 755 rootfs16/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/com.apple.DriverKit-AppleBCMWLAN
sudo chown root:wheel rootfs16/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/com.apple.DriverKit-AppleBCMWLAN
# Fix emoji keyboard
sudo ln -s /System/Library/Fonts/CoreAddition/AppleColorEmoji-160px.ttc rootfs16/System/Library/Fonts/Core/AppleColorEmoji.ttc
# Backboardd patches
./bin/backboarddpatcher rootfs16/usr/libexec/backboardd work/backboardd.patch
./bin/ldid -e rootfs16/usr/libexec/backboardd > work/ents.plist
./bin/ldid -Swork/ents.plist work/backboardd.patch
sudo cp -v work/backboardd.patch rootfs16/usr/libexec/backboardd
sudo chmod 755 rootfs16/usr/libexec/backboardd
sudo chown root:wheel rootfs16/usr/libexec/backboardd
unzip $IPAD_IPSW -d tmp3
hdiutil attach tmp3/$FS_NAME_IPAD -mountpoint rootfs16ipad
hdiutil attach tmp3/$CRYPTEX_OS_NAME_IPAD -mountpoint cryptexOS
hdiutil attach tmp3/$CRYPTEX_APP_NAME_IPAD -mountpoint cryptexApp
# Hm alright. Let's prep some kernel patching here.
./bin/img4 -i tmp3/kernelcache.release.ipad6f -o work/kernel.raw
./bin/img4 -i tmp1/kernelcache.release.iphone8b -o work/kernel-SE.raw
./bin/pmuhax work/kernel.raw work/kernel.patch
./bin/kextport work/kernel.patch work/kernel-SE.raw work/kernel.patch2
python3 patchsrc/audioport.py work/kernel.patch2 work/kernel-SE.raw work/kernel.patch2a
./bin/mthax work/kernel.patch2a work/kernel.patch3
./bin/Kernel64Patcher work/kernel.patch3 work/kernel.patch4 -e -h
# KPlooshFinder was the runtime AMFI bypass for the modified shared cache.
# We now resign the shared cache in dscpatch and register every modified /
# newly-added CDHash in work/trustcache.raw below, so AMFI boots intact.
# Keeping this call parked in case the trust-cache path needs a fallback.
#./bin/KPlooshFinder work/kernel.patch4 work/kernel.patch5
./bin/kerneldiff2 work/kernel.raw work/kernel.patch4 work/kernel.diff
#./bin/kerneldiff2 work/kernel.raw work/kernel.patch5 work/kernel.diff2
./bin/img4 -i tmp3/kernelcache.release.ipad6f -o tmp1/kernelcache.release.iphone8b -T krnl -P work/kernel.diff
#./bin/img4 -i tmp3/kernelcache.release.ipad6f -o tmp1/kernelcache.release.iphone8c -T krnl -P work/kernel.diff2
# Done with that. Can now prep Cryptex
sudo rm -rf rootfs16/System/Cryptexes/OS
sudo rm -rf rootfs16/System/Cryptexes/App
sudo mkdir -p rootfs16/System/Cryptexes/OS
sudo mkdir -p rootfs16/System/Cryptexes/App
sudo rsync -av cryptexOS/ rootfs16/System/Cryptexes/OS
sudo rsync -av cryptexApp/ rootfs16/System/Cryptexes/App
sudo mv -v rootfs16/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld rootfs16/System/Library/Caches
hdiutil detach cryptexOS
hdiutil detach cryptexApp
# ---- iPhone-only frameworks the iPad dyld cache does not carry ------------
# The dyld cache in this build is the iPad's (moved into
# rootfs16/System/Library/Caches above), but the rootfs is the iPhone
# 8's, and several iPhone daemons link frameworks that exist only in
# the iPhone's cache. With neither a cache image nor an on-disk file,
# dyld kills them at launch ("Library missing", namespace DYLD) and
# launchd respawns them forever: on real hardware mobilerepaird
# (CoreRepairKit), nanoregistryd (BridgeReporting), sleepd
# (SleepDaemon), healthrecordsd (HealthRecordsDaemon) and AegirPoster
# (WatchFacesWallpaperSupport) looped like this, burning CPU -- the
# whole device ran hot -- and memory (repeated JetsamEvents,
# SpringBoard jetsammed). Extract those five frameworks from the
# iPhone 8 System Cryptex's cache with the ipsw CLI, re-sign them
# with ldid like the other foreign binaries in this build, and
# install them as standalone files; their CDHashes join the trust
# cache further below, and dyld's on-disk fallback resolves them.
IPHONE_ONLY_FRAMEWORKS=(CoreRepairKit BridgeReporting SleepDaemon HealthRecordsDaemon WatchFacesWallpaperSupport)
hdiutil attach tmp2/$CRYPTEX_NAME_IPHONE -mountpoint cryptexIphone
IPSW_CLI_VERSION=3.1.759
if [[ $(uname -m) == arm64 ]]; then IPSW_CLI_ARCH=macOS_arm64; else IPSW_CLI_ARCH=macOS_x86_64; fi
curl -L -o work/ipsw-cli.tar.gz "https://github.com/blacktop/ipsw/releases/download/v$IPSW_CLI_VERSION/ipsw_${IPSW_CLI_VERSION}_${IPSW_CLI_ARCH}.tar.gz"
mkdir -p work/ipsw-cli
tar xzf work/ipsw-cli.tar.gz -C work/ipsw-cli
for fw in "${IPHONE_ONLY_FRAMEWORKS[@]}"; do
    rm -rf "work/fw-$fw"
    work/ipsw-cli/ipsw dyld extract "cryptexIphone/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64" "/System/Library/PrivateFrameworks/$fw.framework/$fw" -o "work/fw-$fw" --force
    fw_bin=$(find "work/fw-$fw" -name "$fw" -type f | head -1)
    if [[ -z $fw_bin ]]; then
        echo "error: ipsw dyld extract did not produce $fw" >&2
        exit 1
    fi
    ./bin/ldid -S "$fw_bin"
    sudo mkdir -p "rootfs16/System/Library/PrivateFrameworks/$fw.framework"
    sudo cp -v "$fw_bin" "rootfs16/System/Library/PrivateFrameworks/$fw.framework/$fw"
    sudo chmod 755 "rootfs16/System/Library/PrivateFrameworks/$fw.framework/$fw"
    sudo chown root:wheel "rootfs16/System/Library/PrivateFrameworks/$fw.framework/$fw"
done
hdiutil detach cryptexIphone
# Now, copy the H6ISP and fix Graphics.
sudo cp -av rootfs16ipad/System/Library/PrivateFrameworks/H6ISPServices.framework rootfs16/System/Library/PrivateFrameworks
sudo cp -av rootfs16ipad/System/Library/Extensions/AGXMetalA9.bundle rootfs16/System/Library/Extensions

for model in N69 N69u; do
    camera_config="rootfs16/System/Library/PrivateFrameworks/CMCapture.framework/$model"
    camera_setup="$camera_config/CameraSetup.plist"
    vis_config=TuningParameters.Common.VideoStabilization

    sudo plutil -replace AVCaptureDevices.0.stillImageNoiseReductionAndFusionScheme \
        -integer 1 "$camera_config/AVCaptureSession.plist" || exit 1

    for key in TuningParameters.Common "$vis_config"; do
        if ! plutil -extract "$key" raw -expect dictionary -o /dev/null "$camera_setup" >/dev/null 2>&1; then
            sudo plutil -insert "$key" -dictionary "$camera_setup" || exit 1
        fi
    done
    sudo plutil -replace "$vis_config.Version" -integer 2 "$camera_setup" || exit 1
done

hdiutil detach rootfs16ipad
rm -rf tmp2
rm -rf tmp3/$FS_NAME_IPAD
rm -rf tmp3/$CRYPTEX_OS_NAME_IPAD
rm -rf tmp3/$CRYPTEX_APP_NAME_IPAD
# Patch DSC. Needed for multiple functionality fixes. -H writes the new
# ad-hoc CDHash of every CodeDirectory in the subcache so we can feed them
# straight into the trust cache below.
# Target images move between subcaches across cache layouts.
DSC_SUBCACHES=(05 07 09 11 13 29)
if [[ "$VERS" == 16.2 ]]; then
    DSC_SUBCACHES=(05 07 09 11 13 31)
elif [[ "$VERS" == 16.3 ]]; then
    DSC_SUBCACHES=(07 09 11 13 33)
elif [[ "$VERS" == 16.4 || "$VERS" == 16.5 || "$VERS" == 16.6 ]]; then
    DSC_SUBCACHES=(05 09 11 13 31)
fi
DSC_CDHASH_ARGS=()
for DSC_SUBCACHE in "${DSC_SUBCACHES[@]}"; do
    ./bin/dscpatch "rootfs16/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64.$DSC_SUBCACHE" \
        "work/dyld$DSC_SUBCACHE" -H "work/dyld$DSC_SUBCACHE.cdhash"
    sudo mv -v "work/dyld$DSC_SUBCACHE" \
        "rootfs16/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64.$DSC_SUBCACHE"
    DSC_CDHASH_ARGS+=(-H "work/dyld$DSC_SUBCACHE.cdhash")
done
sudo chown root:wheel rootfs16/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64*
sudo chmod 755 rootfs16/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64*

# ---- Trust cache: cover every modified / newly-added binary -----------------
# work/trustcache.raw was seeded from the stock iPhone 8 16.1 rootfs trust
# cache at the top of this script. Everything new on this rootfs — the
# flattened cryptex OS and App trees, iPad-sourced frameworks, N69-only files
# pulled from the SE 15.8.8 rootfs, the binaries we resigned (BCMWLAN dext,
# backboardd), and the just-patched dyld_shared_cache subcaches — gets its
# CDHash appended here so AMFI boots with the stock trust posture. This is
# what lets us retire the KPlooshFinder runtime patch above.
#
# Merge the iPad cryptex trust caches wholesale: each already carries the
# CDHashes for every Mach-O inside that cryptex tree, so we avoid rehashing
# thousands of untouched binaries.
if [[ -f tmp3/Firmware/$CRYPTEX_OS_NAME_IPAD.trustcache ]]; then
    ./bin/img4 -i tmp3/Firmware/$CRYPTEX_OS_NAME_IPAD.trustcache -o work/cryptexOS.trustcache
    ./bin/tcrawappend work/trustcache.raw -m work/cryptexOS.trustcache
else
    echo "warning: iPad OS cryptex trust cache missing; cryptex Mach-O hashes will not be merged" >&2
fi
if [[ -f tmp3/Firmware/$CRYPTEX_APP_NAME_IPAD.trustcache ]]; then
    ./bin/img4 -i tmp3/Firmware/$CRYPTEX_APP_NAME_IPAD.trustcache -o work/cryptexApp.trustcache
    ./bin/tcrawappend work/trustcache.raw -m work/cryptexApp.trustcache
else
    echo "warning: iPad App cryptex trust cache missing; cryptex Mach-O hashes will not be merged" >&2
fi

# Collect every other code object that must be trusted. The stock trustcache
# CLI only ingests Mach-O files, so we gather candidates first and filter by
# magic before handing anything over.
: > work/trust_candidates.list
sudo find rootfs16/System/Library/PrivateFrameworks/H6ISPServices.framework -type f >> work/trust_candidates.list
for fw in "${IPHONE_ONLY_FRAMEWORKS[@]}"; do
    echo "rootfs16/System/Library/PrivateFrameworks/$fw.framework/$fw" >> work/trust_candidates.list
done
sudo find rootfs16/System/Library/Extensions/AGXMetalA9.bundle -type f >> work/trust_candidates.list
sudo find rootfs16 -iregex '.*n69.*' -type f >> work/trust_candidates.list
echo rootfs16/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/com.apple.DriverKit-AppleBCMWLAN >> work/trust_candidates.list
echo rootfs16/usr/libexec/backboardd >> work/trust_candidates.list

: > work/trust_macho.list
sudo bash -c '
while IFS= read -r f; do
    [[ -f "$f" ]] || continue
    magic=$(head -c 4 "$f" 2>/dev/null | od -An -tx1 | tr -d " \n")
    case "$magic" in
        cffaedfe|cefaedfe|cafebabe|bebafeca) printf "%s\n" "$f" ;;
    esac
done < work/trust_candidates.list
' >> work/trust_macho.list
sort -u -o work/trust_macho.list work/trust_macho.list

# Chunked append — keep each invocation well under ARG_MAX on a worst-case
# N69/N69u sweep from the SE 15 rootfs.
if [[ -s work/trust_macho.list ]]; then
    xargs -n 50 sudo ./bin/trustcache append -f 1 work/trustcache.raw < work/trust_macho.list
fi

# dyld subcache CDHashes (produced above via dscpatch -H).
./bin/tcrawappend work/trustcache.raw -f 1 "${DSC_CDHASH_ARGS[@]}"

./bin/img4 -i work/trustcache.raw -o tmp1/Firmware/098-68807-067.dmg.trustcache -A -T trst
# All done with the iPad stuff.
hdiutil detach rootfs16
hdiutil convert -format ULFO -o tmp1/098-68807-067.dmg work/template.dmg
rm -rf work/template.dmg
asr imagescan --source tmp1/098-68807-067.dmg
# Patch restore ramdisk and prep restores, copy iPad 5 SEPfw
cp -v tmp3/Firmware/all_flash/sep-firmware.j72t.RELEASE.im4p tmp1/Firmware/all_flash/sep-firmware.n69.RELEASE.im4p
cp -v tmp3/Firmware/all_flash/sep-firmware.j72s.RELEASE.im4p tmp1/Firmware/all_flash/sep-firmware.n69u.RELEASE.im4p
./bin/img4 -i tmp3/$RAMDISK_NAME -o work/ramdisk.raw
rm -rf tmp3
# bbupdate fix
./bin/apfs-tool work/ramdisk.raw extract usr/lib/libTelephonyUtilDynamic.dylib work/libTelephonyUtilDynamic.dylib
./bin/bbupdaterpatch work/libTelephonyUtilDynamic.dylib work/libTelephonyUtilDynamic.patch
./bin/ldid -S work/libTelephonyUtilDynamic.patch
./bin/apfs-tool work/ramdisk.raw rm usr/lib/libTelephonyUtilDynamic.dylib 
./bin/apfs-tool work/ramdisk.raw add work/libTelephonyUtilDynamic.patch usr/lib/libTelephonyUtilDynamic.dylib 
./bin/apfs-tool work/ramdisk.raw chmod 755 usr/lib/libTelephonyUtilDynamic.dylib 
# restored_external
./bin/apfs-tool work/ramdisk.raw extract usr/local/bin/restored_external work/restored_external
./bin/restored_external64_patcher work/restored_external work/restored_patch
./bin/ldid -e work/restored_external > work/ents.plist
./bin/ldid -Swork/ents.plist work/restored_patch
./bin/apfs-tool work/ramdisk.raw rm usr/local/bin/restored_external
./bin/apfs-tool work/ramdisk.raw add work/restored_patch usr/local/bin/restored_external
./bin/apfs-tool work/ramdisk.raw chmod 755 usr/local/bin/restored_external
./bin/img4 -i work/ramdisk.raw -o tmp1/098-68700-067.dmg -A -T rdsk
# Finish up!
./bin/img4 -i tmp1/Firmware/all_flash/iBoot.n69.RELEASE.im4p -o work/iBoot.dec -k ad86b28172e561c8694035de80e93ba2d4fa9cc3dcb390afeaa991dcb4310103ddfe49b69d5edad2d3989585d73c74b2
./bin/img4 -i tmp1/Firmware/all_flash/iBoot.n69u.RELEASE.im4p -o work/iBoot-n69u.dec -k b35d235c6677fb5553c1eca51207a8be6b3930cddbf2296a488cae37e5f00bfefaed17eb241114d5fed913267ea12a29
./bin/iBootpatch2 -R -i work/iBoot.dec -o work/iBoot.patch
./bin/iBootpatch2 -R -i work/iBoot-n69u.dec -o work/iBoot-n69u.patch
./bin/img4 -i work/iBoot.patch -o tmp1/Firmware/all_flash/iBoot.n69.RELEASE.im4p -A -T ibot
./bin/img4 -i work/iBoot-n69u.patch -o tmp1/Firmware/all_flash/iBoot.n69u.RELEASE.im4p -A -T ibot
rm -rf work
sudo plutil -replace ProductBuildVersion -string $BUILD tmp1/BuildManifest.plist
sudo plutil -replace ProductVersion -string $VERS tmp1/BuildManifest.plist
#sudo plutil -replace BuildIdentities.0.Manifest.KernelCache.Info.Path -string kernelcache.release.iphone8c tmp1/BuildManifest.plist
#sudo plutil -replace BuildIdentities.1.Manifest.KernelCache.Info.Path -string kernelcache.release.iphone8c tmp1/BuildManifest.plist
cd tmp1 
zip -0 -r ../$CUSTOM_IPSW *
cd ..
rm -rf "tmp1"
echo "Restore bundle is created. You can restore it via turdus merula (https://sep.lol)"
exit 0
