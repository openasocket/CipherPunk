# CipherPunk Brand Identity & Visual Asset Pack Brief

## 1. Character Identity

- **Handle:** `CipherPunk` (`id: "cipherpunk"`, Crew Universe Persona #16, `domaincraft` squad, `pipelinePriority: 210`)
- **Alter-Egos (Distinguished Post-Quantum Elders — *The Cipher Masters*):**
  - **`Quantum Quint`** (`quint`, default) — Veteran Bell-Labs / Whitfield-Diffie post-quantum cryptographer: gaunt angular cheekbones with deep analytical lines, wild swept-back silver-streaked leonine hair, tiny round wire specs perched low on the nose as he peers shrewdly over the lenses, high Faraday collar with an etched hexagonal lattice lapel, and a crisp mechanical Enigma cipher-wheel pin.
  - **`Quantum Quinn`** (`quinn`, companion) — Regal Chief Cryptographer: high sculpted cheekbones, calm knowing half-smile with wisdom lines, tall sculptural crown of silver-streaked architectural locs banded with hexagonal titanium cuffs, glasses-free poise, bold hexagonal drop earrings, and a structured origami-folded mandarin collar fastened with a crisp padlock clasp.
- **Tagline:** *"Never roll your own. Version every ciphertext. Prove the cutover."*
- **Visual Collision Guard:** Distinct age, heritage, facial bone structure, eyewear posture (low-perched round wire specs / glasses-free), and hair silhouettes ensure zero overlap across all 15 sibling Crew personas (`NeckBeard`, `Hipster`, `PropellerHead`, `EdgeLord`, `TinFoil`, `InfraSmith`, `RedLine`, `HeadHoncho`, `PaceMaker`, `MeasureUp`, `DealMaker`, `CloutChaser`, `StoryTeller`, `UserChamp`, `RainMaker`).

---

## 2. Visual Language & WCAG Contrast Spec (Co-Designed with Hipster)

CipherPunk pairs the Crew Universe's cohesive **monochrome hand-inked comic / 45° Ben-Day halftone bust** portrait grammar with **precision-instrument obsidian engineering cards** (flat `#0b0f17` / `#141c2b` surfaces, crisp `1.5px` rim strokes, zero blurry neon slop):

- **Light Polarity Portraits (`quint.png`, `quinn.png`, `hero-dual.png`):** Pure transparent RGBA (`alpha = 0` outside the black ink bust contour and orbiting Crew tri-dot ink clusters, solid `#ffffff` interior skin/highlights) so portraits render cleanly on `#ffffff` pages, `#f6f8fa` GitHub tables, and light web cards with zero white cutout halos.
- **Dark Polarity & Die-Cut Stickers (`*-dark.png`, `*-sticker.png`, `hero-dual-dark.png`):** Smooth hand-inked **white die-cut vinyl contour** enveloping both the bust and orbiting Crew tri-dot ink clusters on transparent RGBA with **~9.5% uniform outer safe padding**, preventing clipping inside `border-radius: 50%` circular avatars in `thecrewis.here` and the Crew Tauri desktop app.
- **Color Palette & Verified Contrast:**
  - Obsidian Stage: `#0b0f17` · Card Surface: `#141c2b` · Rim Stroke: `#1b4d5c` / `#00f0b5`
  - Emerald-Cyan Primary Accent (`#00f0b5`): **12.9:1 (AAA)** on `#0b0f17` / **11.5:1 (AAA)** on `#141c2b` — dark surfaces only (never on white)
  - Sky Secondary Accent (`#38bdf8`): **8.95:1 (AAA)** on `#0b0f17` / **7.97:1 (AAA)** on `#141c2b` — dark surfaces only
  - Light-Mode Shields & Badge Text: `#047857` (5.3:1 AA) / `#0369a1` (5.8:1 AA) / `#0f766e` (5.4:1 AA) paired with `#0b0f17` label fills

---

## 3. On-Disk Asset Pack (`assets/`)

Ready for direct ingestion by **GitHub README**, **`thecrewis.here`**, the **Crew Desktop App (`src/components/personas/personaAssets.ts`)**, and third-party integrating apps:

| Asset | Format & Dimensions | Consumer Surface |
| :--- | :--- | :--- |
| `assets/quint.png` · `assets/quint-dark.png` · `assets/quint-sticker.png` | PNG `1024×1024` (RGBA) | Quantum Quint portraits (light, dark, Crew app / `thecrewis.here` sticker) |
| `assets/quinn.png` · `assets/quinn-dark.png` · `assets/quinn-sticker.png` | PNG `1024×1024` (RGBA) | Quantum Quinn portraits (light, dark, Crew app / `thecrewis.here` sticker) |
| `assets/logo.png` · `assets/logo-dark.png` | PNG `1024×1024` (RGBA) | Default persona emblem aliases (mirrors `quint*.png`) |
| `assets/logo-quint.png` · `assets/logo-quint-dark.png` | PNG `1024×1024` (RGBA) | Explicit Quint emblem aliases |
| `assets/logo-quinn.png` · `assets/logo-quinn-dark.png` | PNG `1024×1024` (RGBA) | Explicit Quinn emblem aliases |
| `assets/hero-dual.png` · `assets/hero-dual-dark.png` | PNG `1600×760` (RGBA) | Dual-persona banner (`thecrewis.here/cipherpunk`, README, Crew app) |
| `assets/hero.png` | PNG `1376×768` (RGB) | Precision-instrument dual-persona dark Hero Card |
| `assets/social-card.png` | PNG `1376×768` (RGB) | GitHub OpenGraph & social preview card |
| `assets/gates.png` | PNG `1376×768` (RGB) | 3 Non-Negotiable Gates visual architecture diagram |
| `assets/pipeline.png` | PNG `1376×768` (RGB) | Zero-Downtime 4-Wave Migration + Crew Mesh diagram |
| `assets/badge.svg` · `assets/badge-light.svg` · `assets/badge-dark.png` · `assets/badge.png` | SVG `456×28` · `@2x` PNG `912×56` | Header verification badge (vector + crisp `@2x` raster for GitHub `camo`) |
| `assets/seal.svg` · `assets/seal-quinn.svg` · `assets/seal.png` · `assets/seal-quinn.png` | SVG `256×256` · `@2x` PNG `760×364` | Cryptographic verification seals for reports & README alter-ego cards |
| `assets/cipherpunk.svg` | SVG `128×128` | Hex-lattice geometric mark for `16–32px` favicons & compact Tauri dock |
| `assets/favicon.ico` + `assets/icons/*.png` + `assets/icons/{quint,quinn}.svg` | ICO (16/32/48) · PNG `16/32/48/64/128/180/192/256/512/1024` · SVG `128×128` | Web favicons, Apple touch icon (`180×180`), PWA/app/Tauri/desktop squircle icons (`64..1024`), persona-specific `icon-{quint,quinn}-512.png` |

### Packaging & Sync Distribution

- `package.json` (`"files"`) ships `assets/*.svg` and `assets/icons/*.svg` for lean npm/harness installs.
- `scripts/install-all.js` intentionally filters `assets/*.png` and `assets/*.ico` out of local AI coding harness plugin caches while keeping all HiDPI PNGs and icons committed in `assets/` for GitHub, `thecrewis.here`, `Crew`, and integrating applications.
