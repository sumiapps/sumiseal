# Brand assets and website copy: all rights reserved

The source code in this repository is licensed under AGPL-3.0-only (see `LICENSE`).
**The brand assets and website copy listed below are not.** They are © 2026 Sumiapps, all rights reserved, and are not licensed under the AGPL or any other open-source license.

The brand name is written exactly "Sumiapps": one word, capital S, lower-case "apps", with no space.

## What is reserved

### Names
- Sumiapps, SumiSeal, and the other Sumiapps product names that appear in the site footer (SumiScale, SumiSeed, SumiRedact, SumiFrame, SumiForm, SumiPrint).
- The domains sumiapps.com and seal.sumiapps.com, and the production origin set in `app/src/words.js` (`origin`).

### Logo, wordmark and images
- `app/src/_brand/favicon.svg`
- `app/src/_brand/sumi-mark.svg`
- `app/src/_brand/sumi-mark-dark.svg`
- `app/src/_brand/sumiseal-lockup-v1-light.svg`
- `app/src/_brand/sumiseal-lockup-v1-dark.svg`
- `app/src/og-sumiseal.png` (Open Graph / social preview image)
- The inline Sumi mark (`<svg class="brand-mark">`) in `offline-decryptor/template.html`, and therefore also inside the built files `offline-decryptor/sumi-decryptor-v1.html` and `prod_signing/sumi-decryptor-v1.html`.

### Website copy
These files hold the text of the website in five languages: headings, body text, explanations, page titles and descriptions, changelog entries, and the product names and descriptions in the footer.
- `app/src/words.js` (the text rows in `rows`)
- `app/src/meta_copy.json`
- `app/src/technology_copy.json`
- `app/src/changelog.json`
- `app/src/family.js` (product names and descriptions)

The tests under `tests/` quote some of these strings so they can check them. Those quotes are covered by this file too.

The program code in those same files is AGPL-3.0, for example the `words()`, `home()` and `languages` exports in `words.js`. Only the copy text is reserved.

## What forks must do

If you fork, redistribute, or host a modified version:

1. Remove or replace every file and inline mark listed above, and rewrite the website copy in your own words.
2. Do not use the names Sumiapps or SumiSeal, or a confusingly similar name, as the name of your product, site, or package.
3. Do not imply that Sumiapps made, endorsed, reviewed, or supports your version.
4. Do not present your build as the official SumiSeal offline decryptor. Only the file whose SHA-256 is `e950a608681a238a4fc74a3a13000632af41251a9abb08dbd6be8bbf1fc97b9c`, signed with minisign key ID `449356555BFAB179`, is the official one.

You may say, truthfully, that your project is "based on SumiSeal source code".

## Third-party marks

`app/src/page.js` includes a small X (formerly Twitter) icon that links to the Sumiapps account on X. That icon is a trademark of its owner. It is not covered by the AGPL or by this file.
