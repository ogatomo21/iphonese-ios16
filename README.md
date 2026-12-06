# iphonese-ios16
iOS 16, on a 4-inch iPhone!

And no, this is not for iPhone 5S.

This creates a custom iOS 16 restore IPSW for iPhone SE 1st generation for tether upgrading unofficially.

# Requirements

A Mac/Hackintosh on a modern macOS version (preferably, macOS 14 and up).

At least 40-50GB of free space.

`python3` (used by the audio driver port, the one shipped with macOS / Xcode Command Line Tools is fine).

Common sense

# IPSWs needed

[iPhone SE 15.8.8 IPSW](https://updates.cdn-apple.com/2025FallFCS/fullrestores/122-77321/C113B49D-5014-4DEA-9C43-9AA3D772355B/iPhone_4.0_64bit_15.8.8_19H422_Restore.ipsw)

## iOS 16.1

[iPhone 8 16.1 IPSW](https://updates.cdn-apple.com/2022FallFCS/fullrestores/012-93302/55AD63F9-AC84-4990-8CD8-4025CE5454DE/iPhone_4.7_P3_16.1_20B82_Restore.ipsw)

[iPad 5 16.1 IPSW](https://updates.cdn-apple.com/2022FallFCS/fullrestores/012-93170/0E98AA01-052C-470B-9A14-7D610C1A97C6/iPad_64bit_TouchID_ASTC_16.1_20B82_Restore.ipsw)

## iOS 16.2

[iPhone 8 16.2 IPSW](https://updates.cdn-apple.com/2022FallFCS/fullrestores/032-13972/5EFD89AE-7C97-4708-95D4-3E24BEE08024/iPhone_4.7_P3_16.2_20C65_Restore.ipsw)

[iPad 5 16.2 IPSW](https://updates.cdn-apple.com/2022FallFCS/fullrestores/032-14002/C873A37F-C971-4460-94F2-33F2F7FDF39F/iPad_64bit_TouchID_ASTC_16.2_20C65_Restore.ipsw)

## iOS 16.3

[iPhone 8 16.3 IPSW](https://updates.cdn-apple.com/2023WinterFCS/fullrestores/032-36262/2C10DC57-1287-4AC5-888F-D4A3D3FE21F0/iPhone_4.7_P3_16.3_20D47_Restore.ipsw)

[iPad 5 16.3 IPSW](https://updates.cdn-apple.com/2023WinterFCS/fullrestores/032-35931/D81C1CE6-B15E-4DC7-8687-F44833F4731F/iPad_64bit_TouchID_ASTC_16.3_20D47_Restore.ipsw)

## iOS 16.4

[iPhone 8 16.4 IPSW](https://updates.cdn-apple.com/2023SpringFCS/fullrestores/032-67540/D9CF38D3-6AD5-48E2-9483-68E07376FF54/iPhone_4.7_P3_16.4_20E247_Restore.ipsw)

[iPad 5 16.4 IPSW](https://updates.cdn-apple.com/2023WinterSeed/fullrestores/032-66085/99FA6CBE-2B96-4A78-B677-9B11D4C0E09C/iPad_64bit_TouchID_ASTC_16.4_20E246_Restore.ipsw)

## iOS 16.5

[iPhone 8 16.5 IPSW](https://updates.cdn-apple.com/2023SpringFCS/fullrestores/032-85662/3AF4C04F-D804-4EC7-8289-7DBD52EB3B9E/iPhone_4.7_P3_16.5_20F66_Restore.ipsw)

[iPad 5 16.5 IPSW](https://updates.cdn-apple.com/2023SpringFCS/fullrestores/032-85178/78BCB6E3-2808-4BB6-A86C-2EFB9A4826F0/iPad_64bit_TouchID_ASTC_16.5_20F66_Restore.ipsw)

## iOS 16.6

[iPhone 8 16.6 IPSW](https://updates.cdn-apple.com/2023SummerFCS/fullrestores/042-17993/4DBF8FAB-FDDB-4055-8F2E-D1C9245F38C7/iPhone_4.7_P3_16.6_20G75_Restore.ipsw)

[iPad 5 16.6 IPSW](https://updates.cdn-apple.com/2023SummerFCS/fullrestores/042-17999/66C3164F-AFDE-493B-B51B-6F31DEB70297/iPad_64bit_TouchID_ASTC_16.6_20G75_Restore.ipsw)

Place these inside the downloaded repo.

# Usage

Assuming all IPSWs are present, here is the usage!

`chmod +x build-ipsw.sh`

`./build-ipsw.sh`

When it gets to this prompt:

```
Which iOS version would you like to make custom IPSW for?
1. iOS 16.1
2. iOS 16.2
3. iOS 16.3
4. iOS 16.4
5. iOS 16.5
6. iOS 16.6
Please input an option (1-6):
```

Input the option for the specific 16.x version you've downloaded.

# What works

- Baseband (cellular functionality is NOT fully tested, as my SE 1 is carrier locked to AT&T)
- Camera (thanks to [awazustamin](https://github.com/awazustamin) for [the PR!](https://github.com/pwnerblu/iphonese-ios16/pull/4))
- Wallpaper (thanks to [awazustamin](https://github.com/awazustamin) for [the PR!](https://github.com/pwnerblu/iphonese-ios16/pull/2))
- Jailbreaking (must use palera1n, Dopamine does not work and causes a kernel panic when exploiting the kernel)
- Flashlight
- Bluetooth
- Device audio (speaker)
- Wi-Fi (TSMC units work fine, Samsung units have issues with Wi-Fi, see [this issue](https://github.com/pwnerblu/iphonese-ios16/issues/13) for details)
- Apple services
- SEP
- Touch ID

# What does not work

- Microphone
- Other things I have not tested. They may have issues.

This is an incomplete project, and still has issues. Do not try this on a main device. Proof Of Concept.

After `iPhone_4.0_64bit_16.1_20B82_Restore.ipsw` is created, tether restore this with [turdus merula](https://sep.lol).
