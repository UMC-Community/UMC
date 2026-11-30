/*
 * UMC Core — C API for the iOS host application.
 *
 * UMC Core is compiled as a static Rust library and linked into the app. These
 * entry points block while the async operation runs, so call them from a
 * background queue. Returned strings are JSON and must be released with
 * umc_ios_free().
 */
#ifndef UMC_IOS_H
#define UMC_IOS_H

#ifdef __cplusplus
extern "C" {
#endif

/* Returns the UMC Core version as a JSON string. */
char *umc_ios_version(void);

/*
 * Installs a vanilla Minecraft version into data_dir using the embedded JVM
 * (java_home points at the read-only JRE inside the app bundle).
 *
 * Returns JSON: {"ok":true,...} or {"ok":false,"error":"..."}.
 */
char *umc_ios_install(const char *data_dir,
                      const char *version,
                      const char *java_home);

/*
 * Installs (if needed) and launches a vanilla Minecraft version with the
 * embedded JVM. `cache_dir` becomes java.io.tmpdir. The game runs on a
 * detached JVM thread; use umc_ios_embedded_status() to observe it.
 *
 * Returns JSON with instance_id, process_id and the current main status.
 */
char *umc_ios_install_and_launch(const char *data_dir,
                                 const char *version,
                                 const char *username,
                                 const char *java_home,
                                 const char *cache_dir);

/* -1 not started, 0 running, 1 finished, 2 failed. */
int umc_ios_embedded_status(void);

/* Destroys the embedded JVM, if one exists. */
void umc_ios_shutdown(void);

/* Releases a string returned by this API. */
void umc_ios_free(char *value);

#ifdef __cplusplus
}
#endif

#endif /* UMC_IOS_H */
