#!/usr/bin/env bash
# Makes static/icon.png from misc/icon-source.webp (Heinrich Harder's American
# mastodon): paints out a root, a dead twig and a patch of bare path near the bottom edge with
# neighboring parts of the painting, then crops to the head. Needs ImageMagick.
set -euo pipefail
cd "$( dirname "${BASH_SOURCE[0]}" )/.."
Work=$( mktemp -d )
trap 'rm -rf "$Work"' EXIT
magick misc/icon-source.webp "$Work/art.png"

# patch WIDTH HEIGHT FROM_X FROM_Y TO_X TO_Y: copy an area, with soft edges
patch() {
	magick "$Work/art.png" -crop "$1x$2+$3+$4" +repage \
		\( -size "$1x$2" xc:black -fill white -draw "rectangle 3,3 $(( $1 - 4 )),$(( $2 - 4 ))" -blur 0x1.5 \) \
		-alpha off -compose CopyOpacity -composite "$Work/patch.png"
	magick "$Work/art.png" "$Work/patch.png" -geometry "+$5+$6" -compose over -composite "$Work/next.png"
	mv "$Work/next.png" "$Work/art.png"
}
patch 34 24 464 296 497 296
patch 24 72 545 246 565 246
patch 30 16 409 295 381 295

magick "$Work/art.png" -crop 230x230+345+78 +repage -filter Lanczos -resize 512x512 \
	-strip -depth 8 PNG24:static/icon.png
