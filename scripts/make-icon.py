"""Generates the PopAuth icon: a big white 'P' with a 3D extrusion popping out of a purple background.
Outputs Android adaptive-icon vectors, legacy PNGs, web logo and a 512px preview. Needs playwright + Chrome for PNGs."""
import os, asyncio, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, 'android/app/src/main/res')

# The letter P (108 x 108 canvas, inside the adaptive-icon safe zone). Hole uses even-odd fill.
P = "M36,26H62A19,19 0 0 1 62,64H54V82H36Z M54,40H61A5,5 0 0 1 61,50H54Z"
LAYERS = 8                     # depth of the extrusion
DX, DY = 0.95, 1.15            # direction of the extrusion (down and right)
SHIFT = (-LAYERS * DX / 2, -LAYERS * DY / 2)  # keep the whole thing centred
BG = '#6D28D9'
SIDE_NEAR, SIDE_FAR = (0x7c, 0x3a, 0xed), (0x3b, 0x0f, 0x7a)

def side_color(i):
    t = i / max(1, LAYERS - 1)
    return '#%02X%02X%02X' % tuple(round(a + (b - a) * t) for a, b in zip(SIDE_NEAR, SIDE_FAR))

def svg_group(clip=None):
    out = []
    out.append(f'<g transform="translate({SHIFT[0]:.2f} {SHIFT[1]:.2f})">')
    out.append(f'<path d="{P}" fill="#12052b" fill-opacity="0.38" fill-rule="evenodd" transform="translate({LAYERS*DX+5:.2f} {LAYERS*DY+6:.2f})"/>')
    for n in range(LAYERS, 0, -1):
        out.append(f'<path d="{P}" fill="{side_color(n-1)}" fill-rule="evenodd" transform="translate({n*DX:.2f} {n*DY:.2f})"/>')
    out.append(f'<path d="{P}" fill="#FFFFFF" fill-rule="evenodd"/>')
    out.append(f'<path d="M36,26H62A19,19 0 0 1 80.6,41H36Z" fill="#EDE9FE" fill-rule="evenodd" opacity="0.0"/>')
    out.append('</g>')
    return '\n'.join(out)

def full_svg(view='0 0 108 108', shape='rect'):
    vb = [float(x) for x in view.split()]
    clip = ''
    if shape == 'round':
        clip = f'<clipPath id="c"><circle cx="{vb[0]+vb[2]/2}" cy="{vb[1]+vb[3]/2}" r="{vb[2]/2}"/></clipPath>'
    elif shape == 'squircle':
        clip = f'<clipPath id="c"><rect x="{vb[0]}" y="{vb[1]}" width="{vb[2]}" height="{vb[3]}" rx="{vb[2]*0.22}"/></clipPath>'
    g_open = '<g clip-path="url(#c)">' if clip else '<g>'
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="{view}">
<defs>{clip}
<radialGradient id="glow" cx="30%" cy="22%" r="85%"><stop offset="0" stop-color="#A78BFA"/><stop offset="0.55" stop-color="#7C3AED"/><stop offset="1" stop-color="#5B21B6"/></radialGradient></defs>
{g_open}
<rect x="-10" y="-10" width="130" height="130" fill="url(#glow)"/>
{svg_group()}
</g></svg>'''

def logo_svg():
    # transparent-background version for use inside the app screens
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="14 14 80 80">
{svg_group()}
</svg>'''

def android_vectors():
    layers = []
    layers.append(f'''    <group android:translateX="{SHIFT[0]:.2f}" android:translateY="{SHIFT[1]:.2f}">
        <group android:translateX="{LAYERS*DX+5:.2f}" android:translateY="{LAYERS*DY+6:.2f}">
            <path android:pathData="{P}" android:fillColor="#61120B2B" android:fillType="evenOdd"/>
        </group>''')
    for n in range(LAYERS, 0, -1):
        layers.append(f'''        <group android:translateX="{n*DX:.2f}" android:translateY="{n*DY:.2f}">
            <path android:pathData="{P}" android:fillColor="{side_color(n-1)}" android:fillType="evenOdd"/>
        </group>''')
    layers.append(f'''        <path android:pathData="{P}" android:fillColor="#FFFFFF" android:fillType="evenOdd"/>
    </group>''')
    fg = '''<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="108dp" android:height="108dp" android:viewportWidth="108" android:viewportHeight="108">
''' + '\n'.join(layers) + '\n</vector>\n'
    bg = f'''<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:aapt="http://schemas.android.com/aapt"
    android:width="108dp" android:height="108dp" android:viewportWidth="108" android:viewportHeight="108">
    <path android:pathData="M0,0h108v108h-108z">
        <aapt:attr name="android:fillColor">
            <gradient android:type="radial" android:centerX="32" android:centerY="24" android:gradientRadius="92">
                <item android:offset="0" android:color="#A78BFA"/>
                <item android:offset="0.55" android:color="#7C3AED"/>
                <item android:offset="1" android:color="#5B21B6"/>
            </gradient>
        </aapt:attr>
    </path>
</vector>
'''
    adaptive = '''<?xml version="1.0" encoding="utf-8"?>
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@drawable/ic_popauth_background"/>
    <foreground android:drawable="@drawable/ic_popauth_foreground"/>
</adaptive-icon>
'''
    return fg, bg, adaptive

async def pngs():
    from playwright.async_api import async_playwright
    sizes = {'mdpi': 48, 'hdpi': 72, 'xhdpi': 96, 'xxhdpi': 144, 'xxxhdpi': 192}
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path='/usr/bin/google-chrome', args=['--no-sandbox'])
        page = await b.new_page()
        async def render(svg, px, path):
            await page.set_viewport_size({'width': px, 'height': px})
            await page.set_content(f'<body style="margin:0;background:transparent">{svg.replace("<svg ", f"<svg width=\"{px}\" height=\"{px}\" ", 1)}</body>')
            await page.screenshot(path=path, omit_background=True)
        view = '18 18 72 72'
        for d, px in sizes.items():
            folder = os.path.join(RES, f'mipmap-{d}')
            os.makedirs(folder, exist_ok=True)
            await render(full_svg(view, 'squircle'), px, os.path.join(folder, 'ic_launcher.png'))
            await render(full_svg(view, 'round'), px, os.path.join(folder, 'ic_launcher_round.png'))
        await render(full_svg(view, 'squircle'), 512, os.path.join(ROOT, 'assets/icon-512.png'))
        await b.close()

if __name__ == '__main__':
    os.makedirs(os.path.join(ROOT, 'assets'), exist_ok=True)
    open(os.path.join(ROOT, 'assets/icon.svg'), 'w').write(full_svg('18 18 72 72', 'squircle'))
    open(os.path.join(ROOT, 'www/logo.svg'), 'w').write(logo_svg())
    if os.path.isdir(RES):
        fg, bg, adaptive = android_vectors()
        os.makedirs(os.path.join(RES, 'drawable'), exist_ok=True)
        open(os.path.join(RES, 'drawable/ic_popauth_foreground.xml'), 'w').write(fg)
        open(os.path.join(RES, 'drawable/ic_popauth_background.xml'), 'w').write(bg)
        for f in ('ic_launcher.xml', 'ic_launcher_round.xml'):
            open(os.path.join(RES, 'mipmap-anydpi-v26', f), 'w').write(adaptive)
    if '--no-png' not in sys.argv:
        asyncio.run(pngs())
    print('icon files written')
