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

CipherPunk pairs the Crew Universe's cohesive **monochrome hand-inked comic / 45° Ben-Day halftone bust** portrait grammar with **borderless full-bleed obsidian engineering surfaces** (flat `#0b0f17` / `#0d1117` / `#141c2b` surfaces, neutral `1px` `#1e293b` structural hairlines, **zero colored borders on any image, icon, badge, seal, or card**, zero blurry neon slop):

- **Light Polarity Portraits (`quint.png`, `quinn.png`, `hero-dual.png`):** Pure transparent RGBA (`alpha = 0` outside the black ink bust contour and orbiting Crew tri-dot ink clusters, solid `#ffffff` interior skin/highlights) so portraits render cleanly on `#ffffff` pages, `#f6f8fa` GitHub tables, and light web cards with zero white cutout halos.
- **Dark Polarity Surfaces (`*-dark.png`, `hero-dual-dark.png`):** Edge-to-edge solid `#0d1117` canvas (blending seamlessly into GitHub Dark, matching `TinFoil`, `RedLine`, `InfraSmith`, and `DealMaker`) with a pure `#ffffff` smooth Euclidean die-cut vinyl contour (`15px` radius at `1024×1024`) and zero grey outer hairline.
- **Transparent Die-Cut Stickers (`quint-sticker.png`, `quinn-sticker.png`):** Transparent RGBA (`alpha = 0`) with pure `#ffffff` smooth Euclidean vinyl contour and **~10% uniform outer safe padding**, preventing clipping inside `border-radius: 50%` circular avatars in `thecrewis.here` and the Crew Tauri desktop app (`personaAssets.ts`).
- **Color Palette & Verified Contrast (Color Strictly on Interior Text, Checkmarks & Micro-Glyphs — Never Outer Borders):**
  - Obsidian Stage: `#0b0f17` / `#0d1117` · Card Surface: `#141c2b` · Neutral Structural Rule: `#1e293b` (never colored outer strokes)
  - Emerald-Cyan Primary Accent (`#00f0b5`): **12.9:1 (AAA)** on `#0b0f17` / **11.5:1 (AAA)** on `#141c2b` — dark surfaces only (never on white)
  - Sky Secondary Accent (`#38bdf8`): **8.95:1 (AAA)** on `#0b0f17` / **7.97:1 (AAA)** on `#141c2b` — dark surfaces only
  - Light-Mode Shields & Badge Text: `#047857` (5.3:1 AA) / `#0369a1` (5.8:1 AA) / `#0f766e` (5.4:1 AA) paired with `#0b0f17` label fills

---

## 3. On-Disk Asset Pack (`assets/`)

Ready for direct ingestion by **GitHub README**, **`thecrewis.here`**, the **Crew Desktop App (`src/components/personas/personaAssets.ts`)**, and third-party integrating apps:

| Asset | Format & Dimensions | Consumer Surface |
| :--- | :--- | :--- |
| `assets/quint.png` · `assets/quint-dark.png` · `assets/quint-sticker.png` | PNG `1024×1024` (RGBA light/sticker · RGB `#0d1117` dark) | Elder Quantum Quint portraits (light, dark, Crew app / `thecrewis.here` sticker) |
| `assets/quinn.png` · `assets/quinn-dark.png` · `assets/quinn-sticker.png` | PNG `1024×1024` (RGBA light/sticker · RGB `#0d1117` dark) | Elder Quantum Quinn portraits (light, dark, Crew app / `thecrewis.here` sticker) |
| `assets/logo.png` · `assets/logo-dark.png` | PNG `1024×1024` (RGBA light · RGB `#0d1117` dark) | Default persona emblem aliases (mirrors `quint*.png`) |
| `assets/logo-quint.png` · `assets/logo-quint-dark.png` | PNG `1024×1024` (RGBA light · RGB `#0d1117` dark) | Explicit Quint emblem aliases |
| `assets/logo-quinn.png` · `assets/logo-quinn-dark.png` | PNG `1024×1024` (RGBA light · RGB `#0d1117` dark) | Explicit Quinn emblem aliases |
| `assets/hero-dual.png` · `assets/hero-dual-dark.png` | PNG `1600×760` (RGBA light · RGB `#0d1117` dark) | Primary README & `thecrewis.here/cipherpunk` dual-persona Elders banner |
| `assets/hero.png` | PNG `1376×768` (RGB, borderless full-bleed) | Full-bleed dark Hero Card for web/releases (zero colored border) |
| `assets/social-card.png` | PNG `1376×768` (RGB, borderless full-bleed) | GitHub OpenGraph & social preview card (zero colored borders) |
| `assets/gates.png` | PNG `1376×768` (RGB, borderless full-bleed) | 3 Non-Negotiable Gates visual architecture diagram |
| `assets/pipeline.png` | PNG `1376×768` (RGB, borderless full-bleed) | Zero-Downtime 4-Wave Migration + Crew Mesh diagram (neutral card rules) |
| `assets/badge.svg` · `assets/badge-light.svg` · `assets/badge-dark.png` · `assets/badge.png` | SVG `456×28` · `@2x` PNG `912×56` | Borderless Elder Quint verification badges (1:1 SVG/PNG parity, neutral `#1e293b` hairline) |
| `assets/seal.{png,svg}` · `assets/seal-{dark,light}.{png,svg}` · `assets/seal-quint{,-dark,-light}.{png,svg}` · `assets/seal-quinn{,-dark,-light}.{png,svg}` | PNG & SVG `512×512` (transparent outer canvas, 36-tooth serrated tax-stamp medallion, 1:1 PNG/SVG parity) | Unified Crew 512×512 Serrated Tax-Stamp Verification Medallions for Elder Quint & Elder Quinn (dark-identity default; generated via `scripts/build-assets.py`) |
| `assets/cipherpunk.svg` | SVG `128×128` (`stroke="none"`) | Borderless hex-lattice geometric fallback mark |
| `assets/favicon.ico` · `assets/icons/icon.icns` · `assets/icons/apple-touch-icon.png` · `assets/icons/icon-{16,32,48,64,128,192,256,512,1024}.png` · `assets/icons/favicon-{16,32,48}x{16,32,48}.png` · `assets/icons/icon-{quint,quinn}-{512,1024}.png` · `assets/icons/{quint,quinn}.svg` | ICO (`16/32/48`) · macOS ICNS · Full-bleed `180×180` Apple Touch · Borderless squircle PNGs (`16..1024`, dot-free `<=64px`) · Borderless SVGs (`128×128`) | Complete web, iOS, Android/PWA, macOS, Tauri, and Crew app icon suite (zero colored borders) |

### Packaging & Sync Distribution

- `package.json` (`"files"`) ships `assets/*.svg` and `assets/icons/*.svg` for lean npm/harness installs.
- `scripts/install-all.js` intentionally filters `assets/*.png` and `assets/*.ico` out of local AI coding harness plugin caches while keeping all HiDPI PNGs and icons committed in `assets/` for GitHub, `thecrewis.here`, `Crew`, and integrating applications.
