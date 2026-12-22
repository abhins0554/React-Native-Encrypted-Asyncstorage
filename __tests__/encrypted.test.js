import CryptoJS from "crypto-js";
import {
  Set_Encrypted_AsyncStorage,
  Get_Encrypted_AsyncStorage,
  Remove_Encrypted_AsyncStorage,
  Has_Encrypted_AsyncStorage,
  Get_Encrypted_Storage_Format,
  Get_All_Encrypted_Keys,
  Set_Multiple_Encrypted_AsyncStorage,
  Get_Multiple_Encrypted_AsyncStorage,
  Remove_Multiple_Encrypted_AsyncStorage,
  Migrate_Encrypted_AsyncStorage,
  Rotate_Encrypted_AsyncStorage_Key,
  Clear_Encrypted_AsyncStorage,
} from "../index.js";
import AsyncStorage, {
  __resetMockStorage,
  __getRawMockItem,
  __setRawMockItem,
} from "../test/mocks/async-storage.js";

const KEY = "secret-key";

/** Helper to encode an ENC2$ payload exactly like v2.4.0 did (hex-join MAC). */
function createLegacyV2Payload(plaintext, password, overrides = {}) {
  const iterations = overrides.i ?? 100000;
  const salt = CryptoJS.lib.WordArray.random(16);
  const iv = CryptoJS.lib.WordArray.random(16);
  const key = CryptoJS.PBKDF2(password, salt, {
    keySize: 256 / 32,
    iterations,
    hasher: CryptoJS.algo.SHA256,
  });
  const encrypted = CryptoJS.AES.encrypt(plaintext, key, {
    iv,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7,
  });
  const ct = encrypted.ciphertext;
  const macInput = CryptoJS.enc.Hex.parse(
    CryptoJS.enc.Hex.stringify(iv) + CryptoJS.enc.Hex.stringify(ct)
  );
  const mac = CryptoJS.HmacSHA256(macInput, key);
  const payload = {
    salt: CryptoJS.enc.Base64.stringify(salt),
    iv: CryptoJS.enc.Base64.stringify(iv),
    ct: CryptoJS.enc.Base64.stringify(ct),
    mac: CryptoJS.enc.Base64.stringify(mac),
    i: iterations,
    ...overrides,
  };
  return (
    "ENC2$" +
    CryptoJS.enc.Base64.stringify(CryptoJS.enc.Utf8.parse(JSON.stringify(payload)))
  );
}

beforeEach(() => {
  __resetMockStorage();
  jest.restoreAllMocks();
});

describe("Set_Encrypted_AsyncStorage / Get_Encrypted_AsyncStorage (legacy default)", () => {
  it("round-trips text", async () => {
    await Set_Encrypted_AsyncStorage("text", "k1", "hello", KEY);
    expect(await Get_Encrypted_AsyncStorage("text", "k1", KEY)).toBe("hello");
    expect(await Get_Encrypted_Storage_Format("k1")).toBe("legacy");
  });

  it("returns true on set for text and object", async () => {
    await expect(
      Set_Encrypted_AsyncStorage("text", "a", "x", KEY)
    ).resolves.toBe(true);
    await expect(
      Set_Encrypted_AsyncStorage("object", "b", { x: 1 }, KEY)
    ).resolves.toBe(true);
  });

  it("round-trips object", async () => {
    const obj = { a: 1, nested: { b: "c" } };
    await Set_Encrypted_AsyncStorage("object", "k2", obj, KEY);
    expect(await Get_Encrypted_AsyncStorage("object", "k2", KEY)).toEqual(obj);
  });

  it("round-trips empty string and JSON null", async () => {
    await Set_Encrypted_AsyncStorage("text", "empty", "", KEY);
    expect(await Get_Encrypted_AsyncStorage("text", "empty", KEY)).toBe("");

    await Set_Encrypted_AsyncStorage("object", "jnull", null, KEY);
    expect(await Get_Encrypted_AsyncStorage("object", "jnull", KEY)).toBeNull();
  });

  it("returns null when key missing", async () => {
    expect(await Get_Encrypted_AsyncStorage("text", "missing", KEY)).toBeNull();
  });

  it("returns undefined for invalid type (backward compatible)", async () => {
    await expect(
      Set_Encrypted_AsyncStorage("bad", "k", "v", KEY)
    ).resolves.toBeUndefined();
    await expect(
      Get_Encrypted_AsyncStorage("bad", "k", KEY)
    ).resolves.toBeUndefined();
  });

  it("returns null for object type when ciphertext cannot be parsed as JSON", async () => {
    await Set_Encrypted_AsyncStorage("text", "k3", "not-json", KEY);
    expect(await Get_Encrypted_AsyncStorage("object", "k3", KEY)).toBeNull();
  });

  it("returns null for object type when wrong encryption key", async () => {
    await Set_Encrypted_AsyncStorage("object", "k4", { x: 1 }, KEY);
    expect(
      await Get_Encrypted_AsyncStorage("object", "k4", "wrong-key")
    ).toBeNull();
  });

  it("returns null when stored value is non-string", async () => {
    __setRawMockItem("corrupt_type", 12345);
    expect(
      await Get_Encrypted_AsyncStorage("text", "corrupt_type", KEY)
    ).toBeNull();
  });

  it("throws clear TypeErrors on null/undefined keys or unserializable values", async () => {
    await expect(
      Set_Encrypted_AsyncStorage("text", null, "v", KEY)
    ).rejects.toThrow(TypeError);
    await expect(
      Set_Encrypted_AsyncStorage("text", "k", "v", undefined)
    ).rejects.toThrow(TypeError);
    await expect(
      Set_Encrypted_AsyncStorage("text", "k", null, KEY)
    ).rejects.toThrow(TypeError);
    await expect(
      Set_Encrypted_AsyncStorage("object", "k", undefined, KEY)
    ).rejects.toThrow(TypeError);
    await expect(
      Set_Encrypted_AsyncStorage("text", "k", "v", KEY, { storageFormat: "v99" })
    ).rejects.toThrow(TypeError);
    await expect(
      Set_Encrypted_AsyncStorage("text", "k", "v", KEY, {
        storageFormat: "legacy",
        ttlMs: 1000,
      })
    ).rejects.toThrow(TypeError);
    await expect(
      Set_Encrypted_AsyncStorage("text", "k", "v", KEY, {
        storageFormat: "v2",
        iterations: 50000,
      })
    ).rejects.toThrow(TypeError);
  });
});

describe("storageFormat v2 (backward compatibility + hardening)", () => {
  it("round-trips text and object with PBKDF2+HMAC format", async () => {
    await Set_Encrypted_AsyncStorage("text", "v2t", "hello", KEY, {
      storageFormat: "v2",
    });
    expect(await Get_Encrypted_Storage_Format("v2t")).toBe("v2");
    expect(await Get_Encrypted_AsyncStorage("text", "v2t", KEY)).toBe("hello");

    const obj = { a: 1 };
    await Set_Encrypted_AsyncStorage("object", "v2o", obj, KEY, {
      storageFormat: "v2",
    });
    expect(await Get_Encrypted_AsyncStorage("object", "v2o", KEY)).toEqual(obj);
  });

  it("decrypts v2.4.0 ENC2$ payloads (hex-join MAC compatibility)", async () => {
    const raw = createLegacyV2Payload(JSON.stringify({ ok: true }), KEY);
    __setRawMockItem("v2_old", raw);
    expect(await Get_Encrypted_AsyncStorage("object", "v2_old", KEY)).toEqual({
      ok: true,
    });
  });

  it("returns null when v2 key is wrong (MAC fails)", async () => {
    await Set_Encrypted_AsyncStorage("object", "v2w", { x: 1 }, KEY, {
      storageFormat: "v2",
    });
    expect(
      await Get_Encrypted_AsyncStorage("object", "v2w", "wrong-key")
    ).toBeNull();
    expect(
      await Get_Encrypted_AsyncStorage("text", "v2w", "wrong-key")
    ).toBeNull();
  });

  it("rejects malformed ENC2$ envelopes and out-of-range iterations without throwing", async () => {
    __setRawMockItem("bad1", "ENC2$!!!not-base64!!!");
    __setRawMockItem(
      "bad2",
      "ENC2$" + CryptoJS.enc.Base64.stringify(CryptoJS.enc.Utf8.parse("null"))
    );
    __setRawMockItem(
      "bad3",
      "ENC2$" +
        CryptoJS.enc.Base64.stringify(
          CryptoJS.enc.Utf8.parse(
            JSON.stringify({ salt: "AA==", iv: "AA==", ct: "AA==", mac: "AA==", i: 999999999 })
          )
        )
    );
    const pbkdf2Spy = jest.spyOn(CryptoJS, "PBKDF2");
    expect(await Get_Encrypted_AsyncStorage("text", "bad1", KEY)).toBeNull();
    expect(await Get_Encrypted_AsyncStorage("text", "bad2", KEY)).toBeNull();
    expect(await Get_Encrypted_AsyncStorage("text", "bad3", KEY)).toBeNull();
    // Invalid envelopes and iteration counts must be rejected before PBKDF2 runs.
    expect(pbkdf2Spy).not.toHaveBeenCalled();
  });
});

describe("storageFormat v3 (split keys, authenticated header, TTL)", () => {
  it("round-trips text and object with ENC3$ format and custom iterations", async () => {
    await Set_Encrypted_AsyncStorage("text", "v3t", "hello-v3", KEY, {
      storageFormat: "v3",
      iterations: 10000,
    });
    expect(await Get_Encrypted_Storage_Format("v3t")).toBe("v3");
    expect(__getRawMockItem("v3t").startsWith("ENC3$")).toBe(true);
    expect(await Get_Encrypted_AsyncStorage("text", "v3t", KEY)).toBe(
      "hello-v3"
    );

    const obj = { token: "abc", roles: ["admin"] };
    await Set_Encrypted_AsyncStorage("object", "v3o", obj, KEY, {
      storageFormat: "v3",
      iterations: 10000,
    });
    expect(await Get_Encrypted_AsyncStorage("object", "v3o", KEY)).toEqual(obj);
  });

  it("auto-selects v3 when ttlMs is provided without storageFormat", async () => {
    await Set_Encrypted_AsyncStorage("text", "auto_v3", "secret", KEY, {
      ttlMs: 60000,
      iterations: 10000,
    });
    expect(await Get_Encrypted_Storage_Format("auto_v3")).toBe("v3");
    expect(await Get_Encrypted_AsyncStorage("text", "auto_v3", KEY)).toBe(
      "secret"
    );
  });

  it("returns null and auto-removes expired v3 entries", async () => {
    const nowSpy = jest.spyOn(Date, "now").mockReturnValue(1_000_000);
    await Set_Encrypted_AsyncStorage("text", "exp", "temp", KEY, {
      storageFormat: "v3",
      iterations: 10000,
      ttlMs: 5000,
    });

    nowSpy.mockReturnValue(1_004_999);
    expect(await Get_Encrypted_AsyncStorage("text", "exp", KEY)).toBe("temp");

    nowSpy.mockReturnValue(1_005_001);
    expect(await Get_Encrypted_AsyncStorage("text", "exp", KEY)).toBeNull();
    expect(await Has_Encrypted_AsyncStorage("exp")).toBe(false);
  });

  it("rejects tampered v3 iteration header (AAD-like MAC binding)", async () => {
    await Set_Encrypted_AsyncStorage("text", "v3_tamper", "secret", KEY, {
      storageFormat: "v3",
      iterations: 10000,
    });
    const raw = __getRawMockItem("v3_tamper");
    const env = JSON.parse(
      CryptoJS.enc.Base64.parse(raw.slice("ENC3$".length)).toString(
        CryptoJS.enc.Utf8
      )
    );
    env.i = 10001;
    __setRawMockItem(
      "v3_tamper",
      "ENC3$" +
        CryptoJS.enc.Base64.stringify(
          CryptoJS.enc.Utf8.parse(JSON.stringify(env))
        )
    );
    expect(
      await Get_Encrypted_AsyncStorage("text", "v3_tamper", KEY)
    ).toBeNull();
  });

  it("validates iterations and ttlMs bounds", async () => {
    await expect(
      Set_Encrypted_AsyncStorage("text", "k", "v", KEY, {
        storageFormat: "v3",
        iterations: 500,
      })
    ).rejects.toThrow(RangeError);
    await expect(
      Set_Encrypted_AsyncStorage("text", "k", "v", KEY, {
        storageFormat: "v3",
        ttlMs: -1,
      })
    ).rejects.toThrow(RangeError);
  });

  it("rejects invalid v3 version field before PBKDF2", async () => {
    const raw =
      "ENC3$" +
      CryptoJS.enc.Base64.stringify(
        CryptoJS.enc.Utf8.parse(
          JSON.stringify({ v: 99, s: "AA==", iv: "AA==", ct: "AA==", m: "AA==", i: 10000 })
        )
      );
    __setRawMockItem("bad_v3_ver", raw);
    const pbkdf2Spy = jest.spyOn(CryptoJS, "PBKDF2");
    expect(
      await Get_Encrypted_AsyncStorage("text", "bad_v3_ver", KEY)
    ).toBeNull();
    expect(pbkdf2Spy).not.toHaveBeenCalled();
  });
});

describe("Remove, Has, Format, GetAllKeys, Clear", () => {
  it("supports remove, has, format detection, getAllKeys, and clear", async () => {
    expect(await Has_Encrypted_AsyncStorage("missing")).toBe(false);
    expect(await Get_Encrypted_Storage_Format("missing")).toBeNull();

    await Set_Encrypted_AsyncStorage("text", "k_leg", "a", KEY);
    await Set_Encrypted_AsyncStorage("text", "k_v2", "b", KEY, {
      storageFormat: "v2",
    });
    await Set_Encrypted_AsyncStorage("text", "k_v3", "c", KEY, {
      storageFormat: "v3",
      iterations: 10000,
    });

    expect(await Has_Encrypted_AsyncStorage("k_v3")).toBe(true);
    expect(await Get_Encrypted_Storage_Format("k_leg")).toBe("legacy");
    expect(await Get_Encrypted_Storage_Format("k_v2")).toBe("v2");
    expect(await Get_Encrypted_Storage_Format("k_v3")).toBe("v3");
    expect((await Get_All_Encrypted_Keys()).sort()).toEqual([
      "k_leg",
      "k_v2",
      "k_v3",
    ]);

    await Remove_Encrypted_AsyncStorage("k_v2");
    expect(await Has_Encrypted_AsyncStorage("k_v2")).toBe(false);

    await Clear_Encrypted_AsyncStorage();
    expect(await Get_All_Encrypted_Keys()).toEqual([]);
  });
});

describe("Batch operations (AsyncStorage v3 + v1/v2 + fallback)", () => {
  it("sets, gets (including expired cleanup and __proto__ safety), and removes multiple keys", async () => {
    const nowSpy = jest.spyOn(Date, "now").mockReturnValue(2_000_000);
    await Set_Multiple_Encrypted_AsyncStorage(
      [
        { type: "text", key: "t1", data: "one" },
        { type: "object", key: "o1", data: { count: 2 } },
        {
          type: "text",
          key: "exp1",
          data: "gone",
          options: { storageFormat: "v3", iterations: 10000, ttlMs: 1000 },
        },
        { type: "text", key: "__proto__", data: "safe" },
      ],
      KEY,
      { storageFormat: "v3", iterations: 10000 }
    );

    nowSpy.mockReturnValue(2_005_000);
    const result = await Get_Multiple_Encrypted_AsyncStorage(
      [
        { type: "text", key: "t1" },
        { type: "object", key: "o1" },
        { type: "text", key: "exp1" },
        { type: "text", key: "missing" },
        { type: "invalid", key: "bad" },
        { type: "text", key: "__proto__" },
      ],
      KEY
    );

    expect(result.t1).toBe("one");
    expect(result.o1).toEqual({ count: 2 });
    expect(result.exp1).toBeNull();
    expect(result.missing).toBeNull();
    expect(result.bad).toBeUndefined();
    expect(Object.prototype.hasOwnProperty.call(result, "__proto__")).toBe(true);
    expect(Object.getOwnPropertyDescriptor(result, "__proto__").value).toBe(
      "safe"
    );
    expect(({}).polluted).toBeUndefined();
    expect(await Has_Encrypted_AsyncStorage("exp1")).toBe(false);

    await Remove_Multiple_Encrypted_AsyncStorage(["t1", "o1"]);
    expect(await Has_Encrypted_AsyncStorage("t1")).toBe(false);
    expect(await Has_Encrypted_AsyncStorage("o1")).toBe(false);
  });

  it("handles empty batch arrays cleanly", async () => {
    await expect(
      Set_Multiple_Encrypted_AsyncStorage([], KEY)
    ).resolves.toBe(true);
    await expect(
      Get_Multiple_Encrypted_AsyncStorage([], KEY)
    ).resolves.toEqual({});
    await expect(
      Remove_Multiple_Encrypted_AsyncStorage([])
    ).resolves.toBeUndefined();
  });

  it("falls back to multiGet/multiSet/multiRemove for AsyncStorage v1/v2", async () => {
    const origGetMany = AsyncStorage.getMany;
    const origSetMany = AsyncStorage.setMany;
    const origRemoveMany = AsyncStorage.removeMany;
    AsyncStorage.getMany = undefined;
    AsyncStorage.setMany = undefined;
    AsyncStorage.removeMany = undefined;
    AsyncStorage.multiSet = jest.fn(async (pairs) => {
      for (const [k, v] of pairs) __setRawMockItem(k, v);
    });
    AsyncStorage.multiGet = jest.fn(async (keys) =>
      keys.map((k) => [k, __getRawMockItem(k)])
    );
    AsyncStorage.multiRemove = jest.fn(async (keys) => {
      for (const k of keys) await AsyncStorage.removeItem(k);
    });

    try {
      await Set_Multiple_Encrypted_AsyncStorage(
        [{ type: "text", key: "m1", data: "val" }],
        KEY
      );
      expect(AsyncStorage.multiSet).toHaveBeenCalledTimes(1);
      const res = await Get_Multiple_Encrypted_AsyncStorage(
        [{ type: "text", key: "m1" }],
        KEY
      );
      expect(res.m1).toBe("val");
      expect(AsyncStorage.multiGet).toHaveBeenCalledTimes(1);
      await Remove_Multiple_Encrypted_AsyncStorage(["m1"]);
      expect(AsyncStorage.multiRemove).toHaveBeenCalledWith(["m1"]);
    } finally {
      AsyncStorage.getMany = origGetMany;
      AsyncStorage.setMany = origSetMany;
      AsyncStorage.removeMany = origRemoveMany;
      delete AsyncStorage.multiSet;
      delete AsyncStorage.multiGet;
      delete AsyncStorage.multiRemove;
    }
  });
});

describe("Migrate_Encrypted_AsyncStorage & Rotate_Encrypted_AsyncStorage_Key", () => {
  it("migrates legacy -> v3 and is idempotent", async () => {
    await Set_Encrypted_AsyncStorage("object", "mig", { u: "alice" }, KEY);
    expect(await Get_Encrypted_Storage_Format("mig")).toBe("legacy");

    const migrated = await Migrate_Encrypted_AsyncStorage("object", "mig", KEY, {
      iterations: 10000,
    });
    expect(migrated).toBe(true);
    expect(await Get_Encrypted_Storage_Format("mig")).toBe("v3");
    expect(await Get_Encrypted_AsyncStorage("object", "mig", KEY)).toEqual({
      u: "alice",
    });

    const rawBefore = __getRawMockItem("mig");
    const migratedAgain = await Migrate_Encrypted_AsyncStorage(
      "object",
      "mig",
      KEY
    );
    expect(migratedAgain).toBe(true);
    expect(__getRawMockItem("mig")).toBe(rawBefore);
  });

  it("rotates encryption key safely without overwriting on wrong old key", async () => {
    await Set_Encrypted_AsyncStorage("object", "rot", { secret: 42 }, KEY, {
      storageFormat: "v3",
      iterations: 10000,
    });
    const originalRaw = __getRawMockItem("rot");

    expect(
      await Rotate_Encrypted_AsyncStorage_Key(
        "object",
        "rot",
        "wrong-old-key",
        "new-key"
      )
    ).toBe(false);
    expect(__getRawMockItem("rot")).toBe(originalRaw);

    expect(
      await Rotate_Encrypted_AsyncStorage_Key("object", "rot", KEY, "new-key", {
        iterations: 10000,
      })
    ).toBe(true);
    expect(await Get_Encrypted_AsyncStorage("object", "rot", KEY)).toBeNull();
    expect(
      await Get_Encrypted_AsyncStorage("object", "rot", "new-key")
    ).toEqual({ secret: 42 });
  });

  it("returns false for missing keys or invalid types", async () => {
    expect(
      await Migrate_Encrypted_AsyncStorage("text", "missing", KEY)
    ).toBe(false);
    expect(
      await Rotate_Encrypted_AsyncStorage_Key("text", "missing", KEY, "new")
    ).toBe(false);
    expect(
      await Migrate_Encrypted_AsyncStorage("invalid", "missing", KEY)
    ).toBe(false);
    expect(
      await Rotate_Encrypted_AsyncStorage_Key("invalid", "missing", KEY, "new")
    ).toBe(false);
  });
});
