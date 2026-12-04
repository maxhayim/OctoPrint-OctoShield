// Render PNG branding from the SVG sources with resvg (deterministic, no browser).
//   cd scripts/branding && npm ci && node render.mjs
import { Resvg } from '@resvg/resvg-js';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const A = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'assets');

function render(svg, width, out) {
	const r = new Resvg(readFileSync(join(A, svg)), {
		fitTo: { mode: 'width', value: width },
		font: { loadSystemFonts: true, defaultFontFamily: 'Helvetica' },
	});
	const png = r.render();
	writeFileSync(join(A, out), png.asPng());
	console.log(`${out}: ${png.width}x${png.height}`);
}
render('logo.svg', 512, 'logo.png');
render('logo.svg', 128, 'icon.png');
render('social-preview.svg', 1280, 'social-preview.png');
render('banner.svg', 1280, 'banner.png');
