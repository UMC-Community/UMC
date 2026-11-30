# umc-ios

C ABI for embedding UMC Core in an iOS app. The crate builds as a static
library (`libumc_ios.a`) for `aarch64-apple-ios`; the host application links it
together with the `umc_jvm` bridge and the static JDK from UMC Mobile OpenJDK.

## Build

```sh
rustup target add aarch64-apple-ios
IPHONEOS_DEPLOYMENT_TARGET=15.5 \
  cargo build -p umc-ios --target aarch64-apple-ios --release
```

The header is [`include/umc_ios.h`](include/umc_ios.h). The UMC Mobile OpenJDK
repository wraps this command in
`platforms/ios/scripts/build-umc-core.sh`.

## API

All functions are blocking and must be called from a background queue. Strings
returned by the API are JSON and must be released with `umc_ios_free`.

```c
char *umc_ios_version(void);
char *umc_ios_install(const char *data_dir, const char *version,
                      const char *java_home);
char *umc_ios_install_and_launch(const char *data_dir, const char *version,
                                 const char *username, const char *java_home,
                                 const char *cache_dir);
int   umc_ios_embedded_status(void);
void  umc_ios_shutdown(void);
void  umc_ios_free(char *value);
```

`java_home` is the read-only JRE in the app bundle (it must contain
`lib/modules`). `umc_ios_install_and_launch` sets both `UMC_EMBEDDED_JAVA_HOME`
and `UMC_JAVA_HOME` before invoking the embedded backend.

Status values match `umc_jvm.h`: `-1` not started, `0` running, `1` finished,
`2` failed. Only one JVM can exist per process, so installation without a JVM
can be retried, but a started JVM cannot be restarted in the same process.

## iOS scope

The installer resolves the official Mojang manifest, verifies downloads, and
installs the client, libraries, assets, and logging configuration. It skips
desktop native classifiers (LWJGL/GLFW/OpenAL) because they are macOS/Windows/
Linux binaries and cannot be loaded on iOS. The launcher also filters Mojang's
macOS-only `-XstartOnFirstThread` option: this path calls `JNI_CreateJavaVM`
directly, bypassing the `libjli` launcher that normally consumes it.

Consequently a vanilla client can be installed and handed to the embedded JVM,
but it cannot render until a UIKit/Metal window, OpenGL ES context, input
bridge, and audio backend are implemented.
