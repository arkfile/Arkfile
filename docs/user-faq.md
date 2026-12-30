# Arkfile User FAQ

This document answers common questions about encryption, sharing, accounts, two-factor authentication, offline backups, and billing. It is written for end users and should be kept in sync with client/static/faq.html.

## What is Arkfile?

Arkfile is a privacy-first file vault. Your files and file metadata -- including filenames, SHA-256 content digests, tags, and optional custom-password hints -- are encrypted on your device, in the browser or with the arkfile-client command-line tool, before anything is uploaded. When you register or sign in, your password stays on your device and is never sent to the server. The server cannot read your files or learn your passwords; it sees only your username, public cryptographic salts, and encrypted file sizes needed for storage accounting.

## How does encrypted file sharing work?

When you create a share link for a file, you set a dedicated share password and can optionally add an expiration time or a maximum download count. Your device uses that share password to encrypt a share envelope holding the file's encryption key, a download token, and the file's name, size, and SHA-256 fingerprint. Neither the share password nor the unencrypted metadata ever reaches the server, and your file tags and custom-password hints are never included. Recipients do not need an Arkfile account and do not provide any personal information: they open the share link, enter the share password you send them over a separate channel, and download and decrypt the file directly on their own device. You can revoke an active share link at any time.

## What is two-factor authentication, and can I enroll both TOTP and a security key?

Every Arkfile account must complete two-factor authentication before gaining full access. After proving knowledge of your password, you also verify possession of a second factor. Each account may enroll up to two methods: one authenticator app (TOTP) such as Ente Auth, Aegis, or Bitwarden Authenticator, and one hardware security key such as a YubiKey or Nitrokey. At sign-in you complete whichever enrolled method you prefer; you cannot enroll two TOTP apps or two security keys on the same account today. If you enroll a security key, you may give it an optional label for your own reference, which is encrypted and visible only to you.

## Do I need to enter a PIN on my security key every time I log in?

Usually not, depending on how your key and browser are configured. Arkfile sets user verification to discouraged during both enrollment and sign-in, so a single touch on your YubiKey or Nitrokey is normally enough after you have entered your password, similar to Proton Mail or Bitwarden. Certain keys or browsers may still ask for a PIN in edge cases, and your PIN never leaves the hardware key or reaches Arkfile.

## What are backup codes and how do I use them?

When you enroll two-factor authentication, Arkfile generates ten single-use alphanumeric backup codes. Store them somewhere safe and separate from your authenticator app or security key, because they work regardless of which second-factor method you normally use. Each code works only once.

After entering your username and password on the sign-in screen, you can use a backup code in two ways on the second-factor prompt. Choosing the one-time sign-in option grants full access for that session without changing your enrolled second factor, which is handy when your normal device is temporarily unavailable. Choosing the replacement option lets you enroll a new authenticator app or security key immediately when an old one is lost, invalidates the old second factor, and issues a fresh set of ten backup codes to replace your old list.

## I lost both my second factor and my backup codes. Can I still recover my account?

You cannot recover on your own if both your second factor and all ten backup codes are gone, because Arkfile has no automated email reset. Instead, contact the administrator using the Contact Admin details in the site footer so the admin can verify your identity out of band.

Once verified, the administrator can run a command to reset user MFA to clear your enrolled second factor and backup codes and sign out all active sessions. Your password and encrypted files are untouched. The next time you log in with your password, Arkfile guides you through enrolling a new second factor and saving a fresh set of backup codes.

## Should I save contact information in my account, and how do I reach the administrator?

Saving contact information is optional, and Arkfile never blocks normal use if you leave it blank, but it is strongly recommended if you ever want admin-assisted two-factor recovery. Under Contact Info when signed in, you can save a display name, one or more contact methods such as email or Signal, and notes. That record is encrypted on the server for the administrator alone and is used only for account communication and identity checks during recovery requests. Administrator contact details are always available under Contact Admin in the footer on the homepage and inside the app, as well as on the pending-approval screen.

## I forgot my password. Can the admin reset it?

No. Arkfile has no password reset flow by design. Your password is never sent to or stored on the server, and the same password derives the Account Key on your device that protects your files and metadata. If you lose your Account Password, your encrypted vault cannot be recovered by anyone. Treat your Arkfile password with the same care as a master encryption passphrase.

## Can I use Tor Browser with Arkfile?

Yes. Tor Browser works normally with TOTP six-digit codes for two-factor authentication. Hardware security key login in the web app does not work in stock Tor Browser because Tor Browser disables WebAuthn and FIDO2 by default to resist fingerprinting. If Tor Browser is your primary browser, enroll TOTP, or use the arkfile-client command-line tool with a USB security key instead of lowering Tor Browser's built-in protections.

## What is the difference between the web app and arkfile-client?

The web app encrypts, uploads, downloads, shares, and manages your account directly in the browser with nothing to install. The arkfile-client command-line tool performs the same end-to-end encrypted streaming operations from a terminal, making it ideal for very large transfers, scripting, and offline backup inspection or restoration. Both clients share the same account login, two-factor methods, and encryption format.

## How long can I leave Arkfile unused before I need to sign in again?

A session ends after six hours of inactivity or 24 hours after sign-in, whichever comes first. Active transfers keep a session alive, while background token refreshes and idle open tabs do not, and each browser or CLI login tracks its own clock independently. If an upload, download, or export is already running when the 24-hour mark arrives, that transfer may continue for up to 12 additional hours before the session closes, while any remaining queued files wait until you sign in again.

## What are file tags?

File tags are optional labels -- up to 5 tags of up to 32 characters per file -- that help you organize and filter your vault. Tags are encrypted on your device with your Account Key before upload, so the server stores only opaque ciphertext and tag filtering runs locally on your device after unlock. Share recipients never see your tags, while owner .arkbackup exports preserve them in encrypted form for offline use.

## Can I download and decrypt my whole vault in one go?

Yes, in either client. In the web app, clear any active tag filter, choose Select all matching filter, and click Download selected. From the command line, run arkfile-client download with the 'all' flag and an output directory. Files wrapped with your Account Password decrypt and save first; files protected by a separate custom password follow afterward, displaying any saved password hint before prompting for that file's password.

## How do I delete several files at once?

In the web app, the desktop app, or the Android app, select the files you want to remove, or choose Select all matching filter, then choose Delete all selected. The app asks you to confirm because deletion cannot be undone. Export a backup first if you still need those files. Each selected file is deleted on its own through the same delete action used for a single file.

## How do I export encrypted .arkbackup bundles, and will existing backups be overwritten?

In the web app, select individual files, all visible files, or all files matching your filter -- with no filter active, that selects your whole vault -- and choose Export selected. With arkfile-client you can likewise export one file, listed files, tagged files, or your entire vault into a directory, with each file saved as its own standalone .arkbackup bundle rather than a combined archive. Export never asks for a password because the bundles remain encrypted.

When your browser writes into a chosen folder (or when arkfile-client exports to a directory), bundles are named after your original files, such as photo.png.arkbackup, and existing bundles are never overwritten: any case-insensitive name collision receives a numbered name like photo-1.png.arkbackup instead. Only passing an explicit single-file output path in arkfile-client replaces an existing file, and only after the new export finishes cleanly. Keep in mind that anyone who can browse your local backup folder can read those bundle filenames on disk even though file contents, tags, and hints stay encrypted; if you want filenames hidden on disk, store the folder privately or rename the bundle files, as decryption always restores the true name from inside the encrypted bundle. Browsers without folder-picker support save separate downloads named by file identifier instead.

## How do I inspect or restore a folder of backup bundles later?

Use arkfile-client against the backup directory. To browse without restoring file data, run inspection: it asks for your Account Password once and lists each bundle's original filename, tags, and any saved custom-password hint without reading file contents or prompting for custom passwords.

To restore the folder, arkfile-client checks each file's header so renamed bundles still work and unrelated files are skipped. You enter your Account Password once per account present in the folder; Account-Password files restore first, and each custom-password file then shows its filename, tags, and saved hint before asking for its custom password. Duplicate exports of the same file are restored once, damaged duplicates are skipped when a good copy is present, and a final summary reports everything restored, skipped, or failed.

## What is the backup integrity manifest?

The backup integrity manifest is an optional password-free file that arkfile-client can generate inside a backup folder, recording each bundle's filename on disk, file identifier, byte size, and full-bundle digest. Running a check against the manifest later quickly flags bundles that are missing, altered, truncated, or newly added on a backup drive, without ever storing separate plaintext metadata, tags, or hints and without being required to decrypt your files. It guards against accidental bit rot and incomplete copies rather than an attacker who rewrites both the bundles and the manifest.

## Can I top up my balance with Bitcoin, Monero, or a PayNym?

Yes. On the flagship arkfile.net site, automated Bitcoin and Monero top-ups are supported through a self-hosted Bitcart integration. Choose Top Up Balance in the Billing panel or run arkfile-client billing top-up, enter an amount in US dollars, and open the generated invoice to pay the matching Bitcoin or Monero amount at the current exchange rate. Self-hosted Arkfile operators may enable the same Bitcart integration on their own instances.

For users who prefer to send Bitcoin over a reusable BIP47 PayNym channel, or who wish to avoid the Bitcart checkout flow for any reason, Arkfile also supports manual out-of-band payments when listed in the Billing panel and in arkfile-client billing show. If a PayNym or BIP47 payment code is shown, open a payment channel in a compatible wallet such as Sparrow or Ashigaru, send Bitcoin, wait for 2 confirmations, and contact the administrator with your Arkfile username and the payment transaction ID. If a direct Monero address is shown, send XMR to that address, wait for 10 confirmations, and likewise message the administrator with your username and transaction ID. Out-of-band credit is verified and applied manually by the administrator and is not instant.

## How do automated invoice confirmations work, and will my files lock while I pay?

While your Arkfile tab stays open, it tracks a Bitcart invoice through three states: waiting for payment before a transaction is seen, payment detected while waiting for network confirmation (typically a few minutes to about an hour depending on network load), and payment confirmed once the transaction is final and your US dollar balance is credited automatically. From the command line, arkfile-client billing top-up with the wait option follows the same progression. Nothing is credited if an invoice expires unconfirmed; if you sent a payment after expiration, contact the administrator with your invoice number.

Switching to the payment tab will not lock your vault prematurely. If you unlocked your Account Key for a timed period, Arkfile pauses its normal inactivity lock for up to two hours while the top-up window remains open, though your overall chosen unlock duration still applies and closing or reloading the Arkfile tab locks the key as usual.

## What does the Bitcart payment server learn about me?

The checkout page is run by the Arkfile operator using self-hosted Bitcart software rather than a third-party payment processor. It receives only the US dollar invoice amount and a random invoice identifier -- never your Arkfile username, file metadata, or account details -- and only the Arkfile server knows which account an invoice identifier belongs to. Like any web server, the payment host can observe the network address and browser used to open the checkout page while the transaction itself is recorded on the Bitcoin or Monero network; if you want to keep your IP address private from the checkout host as well, you can open the payment page through Tor.

## Can I subscribe to a storage plan with a credit card?

If the admin has enabled subscription plans, you can set up a subscription from the Billing panel by choosing a plan and completing payment on the hosted checkout page. You can also run arkfile-client subscription plans and then arkfile-client subscription subscribe with the plan name shown there. Checkout leaves Arkfile and opens the payment page, where the card processor handles the card and any receipt email you enter. A successful subscription raises your storage limit for that plan and pauses pay-as-you-go usage charges while the plan remains active.

## How do I cancel a card subscription?

Open Update Subscription in the Billing panel or run arkfile-client subscription portal to manage or cancel the plan. Canceling stops the next renewal. You keep the plan through the end of the current paid period.

## Can I top up my balance while I have a subscription?

No. While a subscription is active, Arkfile does not apply hourly usage charges and does not accept new top-ups. Any prepaid balance already on the account stays there unused until the subscription ends. After the plan ends, usage charges resume if you are above the free storage amount, and top-ups work again.
