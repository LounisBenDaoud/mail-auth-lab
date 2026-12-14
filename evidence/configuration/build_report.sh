#!/usr/bin/env bash
#
# build_report.sh -- rebuild report_out/Rapport_lab_authentification.docx and .pdf
#
# Two builds from the same Markdown:
#   * .docx  uses the PNG figures (Word embeds rasters);
#   * .pdf   uses the vector PDF figures, so line art and type stay crisp
#            when the page is zoomed or printed.
#
# Usage: ./build_report.sh

set -eu
cd "$(dirname "$0")"

mkdir -p report_out

NAME="Rapport_lab_authentification"

echo "Building $NAME.docx ..."
pandoc report.md -o "report_out/$NAME.docx" --toc --toc-depth=2

echo "Building $NAME.pdf ..."
sed 's#diagrams/\([0-9a-z_]*\)\.png#diagrams/\1.pdf#g' report.md \
    > report_out/.report_vector.md

pandoc report_out/.report_vector.md -o "report_out/$NAME.pdf" \
    --toc --toc-depth=2 \
    --pdf-engine=xelatex \
    -V geometry:margin=1.8cm \
    -V mainfont="DejaVu Sans" \
    -V fontsize=9.2pt \
    -V lang=fr \
    -V linestretch=0.97 \
    -V colorlinks=true \
    -V linkcolor=black \
    -V urlcolor=black

rm -f report_out/.report_vector.md 2>/dev/null || true

if command -v pdfinfo >/dev/null 2>&1; then
    PAGES=$(pdfinfo "report_out/$NAME.pdf" | awk '/^Pages:/{print $2}')
    echo "Pages: $PAGES (target 10-12)"
fi

ls -la "report_out/"
