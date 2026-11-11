# TraceBrake website

The landing page is a buildless static site in `docs/`. It uses local CSS, JavaScript, SVG graphics, and a PNG social card; it has no analytics, cookies, external fonts, forms, or third-party JavaScript.

## Local preview

From the repository root:

```powershell
python -m http.server 8080 --bind 127.0.0.1 --directory docs
```

Open <http://127.0.0.1:8080/>. Stop the server with Ctrl+C when finished. No build or package installation is required.

## Design and content

- `index.html`: page copy, metadata, three illustrative scenarios, and links to the repository and alpha releases.
- `tracebrake.css`: responsive layout with reduced-motion support.
- `tracebrake.js`: keyboard-accessible scenario tabs and the footer year.
- `assets/tracebrake-mark.svg`: compact activity-trace brand mark.
- `assets/tracebrake-social-v2.png`: 1200 × 630 Open Graph and Twitter card.
- `assets/tracebrake-social-v2.svg`: matching vector artwork with text converted to paths.

Examples are explicitly labelled illustrations, not live activity or application screenshots. Keep capability wording consistent with the README and preserve the alpha/broker scope notes when editing. The existing overview video and historical graphics remain available at their original paths.

## Rebuild the social image

`scripts/Build-SocialPreview.py` creates the SVG using Segoe UI font outlines. It requires Python `fontTools`, Windows fonts (or `--font-dir`), and optionally Node with `@resvg/resvg-js` to render the PNG:

```powershell
python scripts/Build-SocialPreview.py --resvg <path-to-resvg-js-package>
```

The SVG and PNG are checked in; visitors and static hosting do not need these development dependencies. Always inspect the rendered image at typical link-preview size after edits.

## Publishing

GitHub Pages serves the `main` branch's `/docs` directory at <https://tracebrake.com/>. Other static hosts can serve the same directory without a build step.

Publish `index.html`, CSS, JavaScript, the mark, and both social assets together. Preserve the existing video and older graphics because other pages may link to them. The social image uses a new filename to avoid reusing the previous image URL. Social platforms can also cache page metadata; verify a freshly scraped card after deployment before claiming a specific platform has refreshed its preview.
