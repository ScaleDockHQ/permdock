/**
 * Config keys a release removed, with the message that names their replacement.
 * `parseConfig` refuses them: an unknown key only warns, and a removed key that
 * warns would silently stop doing its job.
 */
const REMOVED_KEYS: Readonly<Record<string, string>> = Object.freeze({
  "doctor.waivers":
    "doctor.waivers moved into the doctor.baseline file in 0.31; list the findings to accept there",
  "doctor.ignore":
    "doctor.ignore moved into the doctor.baseline file in 0.31; list the findings to accept there",
});

/** The message for a removed key at `path`, such as `doctor.waivers`. */
export function removedKey(path: string): string | undefined {
  return Object.hasOwn(REMOVED_KEYS, path) ? REMOVED_KEYS[path] : undefined;
}
