---
'@gentleduck/iam': patch
---

**A plain object made in another realm is read as one, and a symbol key in a bag is left out.** Under Vitest's
`vmThreads` pool `structuredClone` returns objects whose prototype is another realm's `Object.prototype`, as `vm` and
an iframe give, and 6.1.0 refused them as engine options, hooks, adapter options, memory seeds and attribute bags:
`new IamMemoryAdapter(structuredClone(SEED))` threw `IAM_ENGINE_INVALID_CONFIG` naming `__proto__`. The policy targets
already read them. These checks now stop at any realm's `Object.prototype`, which holds no option, field or seed. An
attribute bag with a symbol key was refused as not plain too, though no condition or store reads a symbol key; it is
now left out of the copy. HTTP headers with a symbol key are still refused, since a fetch cannot send one, and so is a
text key that is not enumerable.
