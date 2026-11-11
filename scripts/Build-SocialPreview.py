"""Build the TraceBrake social preview (1200 x 630).

Requires fontTools. Pass --resvg /path/to/@resvg/resvg-js to also render PNG.
Text is converted to paths so the shared image does not depend on installed fonts.
"""
from pathlib import Path
import argparse
import subprocess
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen


ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--resvg', type=Path)
parser.add_argument('--font-dir', type=Path, default=Path('C:/Windows/Fonts'))
args = parser.parse_args()
fonts = {
    'regular': TTFont(args.font_dir / 'segoeui.ttf'),
    'bold': TTFont(args.font_dir / 'segoeuib.ttf'),
}


def text(value, x, y, size, fill, weight='regular', tracking=0):
    font = fonts[weight]
    glyphs = font.getGlyphSet()
    cmap = font.getBestCmap()
    units = font['head'].unitsPerEm
    pen = SVGPathPen(glyphs)
    advance = 0
    for char in value:
        name = cmap[ord(char)]
        glyphs[name].draw(TransformPen(pen, (1, 0, 0, 1, advance, 0)))
        advance += glyphs[name].width + tracking * units / size
    return f'<path fill="{fill}" transform="translate({x} {y}) scale({size / units} {-size / units})" d="{pen.getCommands()}"/>'


parts = ['''<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-labelledby="title desc">
<title id="title">TraceBrake — AI agents. Under your watch.</title>
<desc id="desc">Agent oversight for Windows. Three activity traces lead to a human review point. Runs locally and is open source.</desc>
<defs>
  <radialGradient id="ambient"><stop stop-color="#2a3531"/><stop offset="1" stop-color="#0b1112"/></radialGradient>
  <linearGradient id="trace" x1="0" y1="0" x2="1" y2="0"><stop stop-color="#657e78"/><stop offset="1" stop-color="#f3ba58"/></linearGradient>
</defs>
<path fill="#0b1112" d="M0 0h1200v630H0z"/>
<ellipse cx="1050" cy="305" rx="430" ry="415" fill="url(#ambient)" opacity=".8"/>
<path stroke="#23302e" stroke-width="1" d="M72 518h1056"/>
<g transform="translate(72 61)">
  <rect width="43" height="43" rx="12" fill="#f3ba58"/>
  <path d="M10 23h8l5-10v18l5-10h6" fill="none" stroke="#0b1112" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
</g>
''']
parts += [
    text('TraceBrake', 129, 94, 35, '#f2f0e9', 'bold'),
    text('AGENT OVERSIGHT FOR WINDOWS', 72, 186, 17, '#a7bbb4', 'bold', 2),
    text('AI agents.', 67, 290, 88, '#f2f0e9', 'bold', -2.5),
    text('Under your watch.', 68, 380, 72, '#f3ba58', 'bold', -2.6),
    text('See the activity. Catch the unexpected.', 72, 450, 25, '#b4c0ba'),
    text('LOCAL', 72, 570, 16, '#b4c0ba', 'bold', 2),
    text('OPEN SOURCE', 183, 570, 16, '#b4c0ba', 'bold', 2),
    text('WINDOWS', 387, 570, 16, '#b4c0ba', 'bold', 2),
    text('tracebrake.com', 918, 570, 22, '#f2f0e9'),
]
parts.append('''
<circle cx="156" cy="563" r="2.5" fill="#50675f"/><circle cx="359" cy="563" r="2.5" fill="#50675f"/>
<!-- Activity paths converge on one review point. A conceptual diagram, not a UI capture. -->
<g fill="none" stroke-linecap="round" stroke-linejoin="round">
  <path d="M791 198h48l18-18 18 36 18-18h31q29 0 29 29v41q0 34 34 34h39" stroke="url(#trace)" stroke-width="4"/>
  <path d="M791 302h44l15-17 18 34 18-17h140" stroke="url(#trace)" stroke-width="4"/>
  <path d="M791 406h48l18-18 18 36 18-18h31q29 0 29-29v-41q0-34 34-34h39" stroke="url(#trace)" stroke-width="4"/>
  <path d="M1058 209a93 93 0 1 1 0 186" stroke="#3b4840" stroke-width="1.5"/>
</g>
<g fill="#a7bbb4"><circle cx="786" cy="198" r="6"/><circle cx="786" cy="302" r="6"/><circle cx="786" cy="406" r="6"/></g>
<circle cx="1058" cy="302" r="49" fill="#f3ba58"/>
<g fill="none" stroke="#0b1112" stroke-width="5" stroke-linecap="round">
  <circle cx="1058" cy="293" r="10"/>
  <path d="M1038 320q0-16 20-16t20 16"/>
</g>
</svg>''')
svg = ROOT / 'docs/assets/tracebrake-social-v2.svg'
svg.write_text(''.join(parts), encoding='utf-8')
print(svg)
if args.resvg:
    script = """const fs=require('fs'); const {Resvg}=require(process.argv[1]);
const svg=fs.readFileSync(process.argv[2]);
fs.writeFileSync(process.argv[3], new Resvg(svg).render().asPng());"""
    png = svg.with_suffix('.png')
    subprocess.run(['node', '-e', script, str(args.resvg.resolve()), str(svg), str(png)], check=True)
    print(png)
