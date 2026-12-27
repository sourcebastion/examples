# M111 product-tour assets

Static screenshots and gallery for SourceBastion's public Examples page.
Publication remains subject to owner approval and independent review.
This repository's existing GitHub Pages source is the `pages` branch.

## Capture

- Platform source: `16c8fee3285498ce205a82979cd10773cc923527`; pending changes
  affect public landing/example templates and the guest header label only.
- Chromium / Playwright, 1440×1000 viewport, full-page WebP, quality 85,
  reduced motion; local Uvicorn and disposable in-memory SQLite.
- Existing `AccountFixtureBuilder.canonical("A6", case_id="product_demo")`.
- Three synthetic findings seeded using the existing vulnerability test helper.
  No live customer, payment, source-provider or scanner access.
- Scanner-policy authoring/settings enabled for the capture. Unavailable
  controls and empty states are retained. No unsupported populated report is
  simulated; the gallery links to the separate published top-200 report.
- Settings contains a disposable fixture session and no active API token.

## Screens

| Image | Application route |
| --- | --- |
| dashboard.webp | `/account/home` |
| vulnerabilities.webp | `/account/vulnerabilities` |
| scanner-policies.webp | `/account/policy/sets` |
| pipeline-policies.webp | `/account/policy/sets?type=pipeline&template=strict` |
| code-sources.webp | `/account/repositories` |
| reports.webp | `/account/reports` |
| scans.webp | `/account/checks` |
| activity.webp | `/account/billing/diagnostics` |
| workflows.webp | `/account/workflows` |
| settings.webp | `/account/settings` (redirects to `/account`) |

Serve the repository with a standard static HTTP server to preview. No build,
JavaScript, third-party fonts or new provider is required. Review image content
and relative links before publication. Keep the existing top-200 data unchanged.

## Landing-page report excerpt

`report-row.webp` (2400×198) and `report-row-mobile.webp` (686×726) capture the
published `top-github-projects/index.html` table header and rank-3 row,
`public-apis/public-apis`, using its existing desktop/mobile styles. Other rows
and the table caption were omitted from the screenshot; source data is unchanged.
The landing-page caption supplies the December 15, 2026 grading date and notes
provisional coverage. The image links to the original `#rank-3` row.
