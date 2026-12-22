const store = new Map();

export function __resetMockStorage() {
  store.clear();
}

export function __getRawMockItem(key) {
  return store.has(key) ? store.get(key) : null;
}

export function __setRawMockItem(key, value) {
  store.set(key, value);
}

export default {
  getItem: async (k) => (store.has(k) ? store.get(k) : null),
  setItem: async (k, v) => {
    store.set(k, v);
  },
  removeItem: async (k) => {
    store.delete(k);
  },
  getMany: async (keys) => {
    const out = Object.create(null);
    for (const k of keys) {
      out[k] = store.has(k) ? store.get(k) : null;
    }
    return out;
  },
  setMany: async (entries) => {
    for (const [k, v] of Object.entries(entries)) {
      store.set(k, v);
    }
  },
  removeMany: async (keys) => {
    for (const k of keys) {
      store.delete(k);
    }
  },
  getAllKeys: async () => Array.from(store.keys()),
  clear: async () => {
    store.clear();
  },
};
