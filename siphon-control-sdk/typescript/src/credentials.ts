/**
 * Digest credentials an app gives one leg.
 *
 * A leg given them answers its 401/407 challenges with them, ahead of the
 * credentials of the gateway it goes to and any a script set, and for the
 * challenges of its dialog too. For a carrier that puts every account behind
 * one SIP host and authenticates each with its own password, where the host
 * cannot say which account a call is for. With a `realm` they answer only a
 * challenge naming it: a leg challenged for another does not answer and ends
 * `unauthorized`.
 *
 * The password lives in a private field: `console.log`, `util.inspect`,
 * `String()` and `JSON.stringify` of these never show it, and no error the SDK
 * raises about one quotes it. Only the frame sent to siphon carries it.
 */

const INSPECT = Symbol.for("nodejs.util.inspect.custom");

export class Credentials {
  /** The digest username. */
  readonly username: string;
  /** The realm these answer alone, or `undefined` for any. */
  readonly realm: string | undefined;
  readonly #password: string;

  constructor(username: string, password: string, realm?: string) {
    for (const [name, value] of [
      ["username", username],
      ["password", password],
    ] as const) {
      if (typeof value !== "string" || value.trim() === "") {
        throw new TypeError(`credentials ${name} must be a non-empty string`);
      }
    }
    if (realm !== undefined && (typeof realm !== "string" || realm.trim() === "")) {
      throw new TypeError("credentials realm must be a non-empty string");
    }
    this.username = username;
    this.realm = realm;
    this.#password = password;
  }

  /** The object the server reads, password included. For the wire alone. */
  toWire(): Record<string, string> {
    const wire: Record<string, string> = { username: this.username, password: this.#password };
    if (this.realm !== undefined) wire.realm = this.realm;
    return wire;
  }

  toString(): string {
    const realm = this.realm === undefined ? "" : `, realm=${JSON.stringify(this.realm)}`;
    return `Credentials(username=${JSON.stringify(this.username)}, password=***${realm})`;
  }

  /** What `JSON.stringify` shows: never the password. */
  toJSON(): Record<string, string> {
    const shown: Record<string, string> = { username: this.username, password: "***" };
    if (this.realm !== undefined) shown.realm = this.realm;
    return shown;
  }

  [INSPECT](): string {
    return this.toString();
  }
}

/**
 * The wire form of a `credentials` option: a {@link Credentials} only, so a
 * plain object holding a password is refused rather than sent and logged.
 */
export function credentialsToWire(value: unknown, where: string): Record<string, string> | undefined {
  if (value === undefined || value === null) return undefined;
  if (!(value instanceof Credentials)) {
    throw new TypeError(`${where} "credentials" must be a Credentials`);
  }
  return value.toWire();
}
