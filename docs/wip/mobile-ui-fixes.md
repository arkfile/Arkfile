# Mobile UI fixes

The website changes described below are in the tree, including a follow-up pass on narrow screens: shorter file and share cards, 16px share URLs, a two-column account nav, less stacked padding, and a sticky Files / Upload / Shares jump. Narrow layout stays inside `@media (max-width: 768px)`. Copy and state fixes (share labels, the locked share screen, the cache-key dialog, danger buttons, the custom-password hint) apply at every width because they were wrong on the desktop site too. On a wide screen, More and Details stay expanded and do not change the row. The compact-layout rules the Kotlin app should follow, without copying this CSS, are in `docs/wip/kotlin-app.md` under Theme, Layout, and Desktop Targets.

Audit of the signed-in web app and the public share page at phone width on `test.arkfile.net`. The layout viewport was 390 by 844 CSS pixels, which is under the app's 768px breakpoint in `client/static/css/styles.css`. A second check of the unlocked share page used 360 by 700. Nothing on the pages that were measured overflowed the page horizontally. The problems were small hit targets, text that did not fit inside its control, stacked or nested scrolling, and a few labels that stayed wrong after the screen changed.

## What was exercised

Signed in as `devtestuser55` with TOTP. Cached the Account Key for the session. Opened file metadata for the Indian spot-billed duck image. Created one extra share of that file. Downloaded that image from the vault. The download integrity panel reported `File checksum: OK` for `0bc7c68cd0bc5e69224fac8273c8b23509bd429dd35d65e084e71d7d86249d4d`. A session fetch of `GET /api/files/339ca45f-763b-4276-a15e-8f37c0aa1fd2/export` returned 200, `application/octet-stream`, `Content-Disposition` filename `339ca45f-763b-4276-a15e-8f37c0aa1fd2.arkbackup`, 66670 bytes, magic `ARKB`. The Export Backup button itself starts a native browser download and does not draw an in-page progress panel, so the download shelf was not confirmed visually. Uploaded a 48 byte `mobile-audit.txt`. Saved contact information, then saved an edited note. Opened Edit Tags. Unlocked `https://test.arkfile.net/shared/WJcWNnNcQSut-svMMtKNPvDrxicKws2LFMbhvS4V3aw` with the share password equal to the filename and downloaded it. The page toasted `Download complete!` and `File checksum: OK` for `8a24ccc1a31e46b1b44309426c8b8c87f7451b30505ba92be0a97a31c0797ddc`.

Billing, Security Settings, and Verify File were not opened. They use the same full-screen `.security-panel` as Contact Info, which did fit a 390px screen with the Close control in a sticky header.

## Residue on the test account

Left in place for `devtestuser55`, who is expected to be deleted after this audit:

- File `mobile-audit.txt`, id `5575c049-b117-4205-a428-bbef40147561`.
- An extra never-expiring share of the Indian spot-billed duck image: `https://test.arkfile.net/shared/HRGyTSKwayzH02Pcp06pQZi-RrgsjdnnoVV2-CEaiRE`. Share password is `MobileShareAudit55xx`.
- Contact record: display name `devtestuser55`, email `mobile-audit@example.com`, notes `Mobile audit note, edited`.

The three original duck files and their three original shares were not revoked or deleted.

A later Chrome pass added two more records on the same account:

- File `arkfile-browser-pass-upload.txt` (a short text file, well under 5 MB).
- One share created while checking the Create Share progress card. The share password is `BrowserPassShare55xx`. The share URL was not recorded.

## Homepage and login

The marketing page fits. Register and Login are full width of the content column and 41px tall. Footer links (FAQ, Terms, Privacy, View Code) are 17px tall at 13.6px type, which is a small tap target.

The login card is 292px wide inside the 390px viewport. Inputs are 45px tall. The submit button is 67 by 36 and sits at the left of the card rather than spanning the card. The password visibility control is 32 by 32.

The TOTP dialog fits vertically on an 844px screen, including Cancel. The button labeled `Set up a new second factor with a backup code` is `white-space: nowrap` with overflow visible. At 390px its text is 302px wide inside a 289px button, so the last characters paint outside the button. The same label will be worse at 360px.

After TOTP succeeded, the Cache Account Key dialog opened while the `Verifying...` progress card was still on screen. The progress card's z-index is 1500 and the cache dialog is 10000, but the progress card is taller than the dialog and its lower half (the word Verifying and the bar) sticks out underneath. The cache dialog's close control measures 12 by 24.

## Signed-in vault

The nav is four links plus Logout, wrapping to three right-aligned rows at 14px / 36px tall. Logout sits alone on the third row. The signed-in header does not show the username.

Upload Files comes before Your Files. The upload block is about 637px tall, so the file list starts near 1140px of document scroll. On a phone the first thing after login is the upload form, and the files the user came to manage are a full screen below it.

Inside that form, with `Use my account password` selected, the Password Hint field is still shown. Hints apply to custom-password files. The account and custom radios are 13 by 13. Their labels are tall enough to tap. The Upload button is 76 by 36.

Your Files lives in `#filesList`, a nested scroller with `max-height` about 676px and `overflow: scroll`. Three file cards already exceed that, and each card is about 300px, so the user scrolls the page to reach the list and then scrolls inside the list. Your Shares is a second nested scroller (`#sharesList`, max-height 640px, content about 1234px for the three original shares). The green file-list scrollbar sits at the right edge of a 278px-wide list and does not cover the action buttons.

File action buttons wrap onto three rows and are 36px tall, which is usable. Tag chips are `<button>` elements at 20px tall and 11.2px type. Per-file checkboxes and Select all shown are 13 by 13. Bulk actions stack: Select all matching filter, then Download selected, then Export selected beside Clear selection. Disabled bulk buttons stay visible, which is fine.

Long filenames wrap inside the card. `Indian-spot-billed duck-Anas-poecilorhyncha-2.jpg` breaks mid-token (`poeci` / `lorhyncha`). `Duck_Hunt_Dog_Duck-1234567890.webp` breaks inside the digit run. The metadata dialog, by contrast, wraps the same filename and the SHA-256 cleanly and fits in the viewport (371 by 627, 10px from the left edge).

## Shares the owner already created

Share URL and its Copy button stack, which is the intended mobile rule, and the URL input is 12px type. The card is 240px of text width.

`Created:` is printed twice. `share-list.ts` builds `createdText` as `Created: ${date}` and the template wraps that in another `<span class="stat-label">Created:</span>`. The same pattern will read `Expiration: Expires: ...` when a share has an expiry, because `expiresText` already starts with `Expires:` for that case. `Size:` is placed entirely in the label, with no separate value, which is why it does not double.

The SHA-256 value is ellipsized to about 123px and the Copy control beside it is 45 by 18 at 12.5px type. The hash itself is available on the full string in the DOM and via the button, but the button is a small target sitting on a crowded line with the truncated id below it.

## Create Share

The dialog is 337 by 648 and fits an 844px screen with the footer buttons on screen. On a 667px-tall phone the same dialog would run past the viewport. The dialog scrolls only if its own content overflows. It did not overflow at 844px.

The close control is again 12 by 24. The share-password placeholder is `Strong share password (20+ chars required)` and the visibility toggle covers the end of it, so the field shows `Strong share password (20+ char:`.

While typing, the live checklist can show `[X] Missing: special character` and `Requirements met` at the same time. Special characters are not required once the other rules pass, but the failing line and the success line appear together and will push the expiry row and the footer down on a short screen.

Share Created itself fits. The URL field shows a truncated URL, with Copy URL and Done at 36px tall. Close is 12 by 24.

## Contact information

The panel is a full-viewport overlay and is the best-fitting of the account panels. Close is in the header at 58 by 35. Inputs and Save and Delete are full width. Adding a method stacks the type select, the value field, and a right-aligned remove button. The remove button's label is the literal text `[X]` at 47 by 36.

Save and Delete use the same computed colors (`rgb(45, 106, 159)` background, `rgb(204, 231, 255)` text and border). Delete is a `danger-button` in the markup and does not look destructive. Saving and then saving an edited note both toasted `Contact information saved.`

## Edit Tags

The dialog fits. Filename, empty state, add field, and the replace pair stack. Add, Replace, and Close are 36px and left or right aligned rather than full width. No overflow.

## Share recipient page

The unlock card fits. Unlock File is 103 by 36. The visibility toggle is 32 by 32. Back to Arkfile is 18px tall.

After a correct password, `showFileDetails` in `client/static/js/src/shares/share-access.ts` hides `#shareAccessForm` and reveals `#fileDetails`, and it leaves the `Locked` label and `This file is protected with a password.` on screen above the filename. The unlocked page still says the file is locked.

The expected digest uses `word-break: break-all` and wraps. The `copy` button next to it is 42 by 18. The Verify File input is prefilled with the full digest and is horizontally scrolled: at 360px the input client width is 276px and the text scroll width is 545px, so most of the digest is clipped until the user scrolls inside the field. Download is 96 by 36. On a 700px-tall viewport the Verify button sits below the fold (top 855). The download itself succeeded.

## Suggested order

These items are implemented in the website. The notes above are the audit that led to them.

1. Stop leaving the share page in the locked state after unlock, and stop doubling `Created:` and `Expires:` in the owner share cards.
2. Give modal close controls a real hit area. Let the long TOTP re-enroll label wrap. Keep the share-password placeholder readable beside the visibility toggle.
3. Dismiss the TOTP `Verifying...` card before the Cache Account Key dialog is shown, or keep that progress card from painting outside the dialog.
4. Make Delete on the contact panel look different from Save.
5. Raise the smallest targets: tag chips, hash Copy, footer links, and the 13px checkboxes and radios. Full-width primary buttons on the login, unlock, and upload forms would match the contact panel.
6. Revisit nested scrolling. On a phone, `#filesList` and `#sharesList` force a second scroll after a long upload form. Putting the file list above the upload form, or letting the lists grow with the page, would remove that.
7. Let the prefilled share-verify digest wrap or use a smaller monospace size so the full hash is visible without an inner horizontal scroll.

## Recheck after deploy

The items in Suggested order are in the deployed test site. A later pass signed in as `devtestuser55` in fresh Chrome, Firefox, and WebKit sessions, at 390 by 844 and at 1280 by 900. Safari is not installed on the test machine, so WebKit 26.5 stood in for it. These are desktop engines with a narrow window, not Firefox for Android.

Confirmed in all three engines:

- The homepage footer line `Arkfile Server: test.arkfile.net -- Commit: f06d029` is fully on screen at phone width on the first load, with about 80px of footer padding under it. Desktop keeps the normal 32px footer padding, and the same line is fully visible there too. No horizontal overflow at either width.
- Login fills the form width. The TOTP re-enroll label wraps (`white-space: normal`, 289 by 48, scroll width equal to the button). The Cache Account Key dialog opens with no progress card under it.
- At 390px the file list is above the upload form, both lists grow with the page (`overflow: visible`, `max-height: none`), Delete is coral (`rgb(224, 92, 92)`), Metadata / Edit Tags / Export Backup sit inside a closed More control, and a share card orders Revoke before Details. Copy is a full-width button under the share URL. The password hint stays hidden while the account password is selected.
- At 1280px those three file buttons are on the row, share details are expanded without a disclosure, and the Copy button's vertical midpoint matches the share URL field.

Confirmed in Chrome only:

- Create Share keeps the dialog up, shows `Creating Share` / `Deriving the share key. This may take a few seconds.`, disables Cancel while that runs, and then opens the share URL dialog.
- Download of `mobile-audit.txt` completed with no browser download failure. The saved file was 20 bytes. This was a desktop Chrome download, not Firefox for Android's download manager.
- The existing share `https://test.arkfile.net/shared/WJcWNnNcQSut-svMMtKNPvDrxicKws2LFMbhvS4V3aw` unlocked without still saying the file was locked, and Download was on the page.
- Billing, Security Settings, Verify File, and Contact Info opened at desktop width. Contact Delete and the security panel's destructive button are coral. None of those panels overflowed sideways. Their close controls measured 51 by 23 at 1280px, which is the desktop size. They were not measured again at 390px.

## Dialog and TOTP changes

A wrong TOTP code is no longer reported as an expired session. `handlers/auth.go` returns 401 for both `Invalid TOTP code` and a dead login session. `client/static/js/src/auth/totp.ts` now reads the message. `Invalid TOTP code` and `Invalid backup code` stay on the TOTP dialog. Any other 401 still clears the session and returns to login. The same split applies to TOTP setup completion.

Per-file Export Backup shows the progress card while the session is checked and the download is started, then a success notice that the browser is saving the `.arkbackup` file. A session failure or an export error opens a Close dialog instead of `alert()`.

Browser `alert()` and `confirm()` dialogs in the web app now use the same styled modal (`showDismissDialog` for a notice, `askConfirm` for a choice):

- Checkout and the billing portal, when they cannot start (`client/static/js/src/ui/billing.ts`).
- Delete file (`client/static/js/src/files/list.ts`). Confirm is Delete, and it is coral.
- Revoke share (`client/static/js/src/shares/share-list.ts`). Confirm is Revoke, and it is coral.
- Delete contact information, including the pending-approval form (`client/static/js/src/ui/contact-info.ts`). Confirm is Delete, and it is coral.
- Remove a second factor, and regenerate backup codes (`client/static/js/src/auth/mfa-settings.ts`). Remove is coral.
- Retry failed downloads (`client/static/js/src/files/download-batch.ts`).
- Confirm a large export, and retry failed exports (`client/static/js/src/files/export-batch.ts`).

Cancel, Escape, and the backdrop all decline a confirmation, and `ModalManager.closeAllModals()` also resolves any open confirmation as declined. The narrow file-card Delete button stays one grid cell wide, the same width as Download and Share.

Additional frontend fixes from the code review:

- Regenerating backup codes in Security Settings (`client/static/js/src/auth/mfa-settings.ts`) now displays the newly generated codes in a modal with a Download Backup Codes button instead of discarding them behind a toast.
- The Recommended TOTP Apps modal (`client/static/js/src/ui/modals.ts`) now wires its Close button against the modal element itself (instead of querying the document before append) and replaces its inline `onmouseover`/`onmouseout` attributes with a CSS class.
- `deriveKeyArgon2id` (`client/static/js/src/crypto/primitives.ts`) yields one paint frame (raced with a 50 ms fallback timer for background tabs) before running synchronous Argon2id so progress cards and disabled button labels actually render before the main thread blocks.
- The share recipient Unlock File button (`client/static/js/src/shares/share-access.ts`) disables while unlocking and guards against double submission, re-enabling on wrong password or transient failure and staying disabled on permanent 403/404.
- The File Metadata modal (`client/static/js/src/files/list.ts`) removes its `keydown` listener on Close button and backdrop clicks, not only on Escape.
- `scripts/testing/e2e-playwright.ts` now confirms file deletion, share revocation, and contact info deletion through `[data-testid="confirm-modal"]` instead of native browser `dialog` events.

## Still worth doing

Firefox for Android still needs a pass on a real phone. Desktop Firefox does not show the Android download manager's `Download failed` notice, and it does not ask for the microphone when a file input opens. Those two reports came from Firefox on Android. The plaintext `Content-Length` fix is deployed, and desktop Chrome accepted a download, but that does not prove the Android notice is gone. Denying the microphone prompt should still open the file picker. Arkfile does not request the microphone.

Billing, Security Settings, Verify File, and Contact Info still need the phone-width close-control and last-line check. The Create Share dialog was not opened on a short window (around 667px tall), which was the size that looked likely to push the footer buttons off screen before the dialog could scroll.
