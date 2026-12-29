# The README's key art

The images on the [front page](../../README.md) are made, not drawn. `art.html` lays each one out as a
`<section class="slide">` in the console's own type (Outfit and JetBrains Mono, bundled) and palette, over
pictures of the demo, and two scripts render them:

```bash
node scripts/screenshots.mjs    # docs/screenshots/*.png, from the demo
node scripts/readme-art.mjs     # docs/readme/*.png from art.html, and caught.gif from the front page
```

Both need Playwright (`PLAYWRIGHT_MODULE` can point at an installed copy), and the GIF needs `ffmpeg`.
`social-preview.png` is the repository's social preview (1280 x 640): GitHub takes it under Settings,
General, Social preview. Everything shown is synthetic: RFC 5737 addresses, RFC 2606 names, made-up people.
