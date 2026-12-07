# Deploying the approval page (AWS S3 + CloudFront)

The canonical home of this page is
`https://approve.northernpeaks.dev` (passlane#84) — the domain the CLI
defaults to and the iOS app accepts by default, so they agree with no
overrides. It has been live since 2026-12-07 (passlane#103). The first
deployment lives on at `https://approve.anssipiirainen.com`: page
enrollment against it keeps working (`--page` /
`$PASSLANE_APPROVAL_PAGE`), and it stays deployed for now — see "The
first deployment" below.

Both are S3 for the bytes, CloudFront for HTTPS and the domain, and an
ACM certificate (us-east-1) validated through Route 53, where the
zone lives. The same script deploys either domain.

| Deployment | Command | State |
| ---------- | ------- | ----- |
| `approve.northernpeaks.dev` (canonical) | `./deploy.sh` | **Live** since 2026-12-07; provisioned with `AWS_PROFILE=anssi-admin` — see "How it was provisioned" below |
| `approve.anssipiirainen.com` (first) | `./deploy.sh --domain approve.anssipiirainen.com` | Live; repeat deploys work with the default profile |

## One-time / every deploy

```sh
cd page
./deploy.sh                                  # canonical domain
./deploy.sh --domain approve.anssipiirainen.com   # the first deployment
```

The script is idempotent. It uses the AWS CLI profile named
`anssipiirainen.com` (override with `AWS_PROFILE`) for everything that
profile can do, and:

> **Two profiles, two situations.** The `anssipiirainen.com` profile
> (IAM user `S3-www`) can manage S3 and read CloudFront/ACM, but it
> **cannot request certificates, write Route 53 records, or create
> distributions**.
>
> - **First provisioning on a new domain** — run with a profile that has
>   those rights, e.g. `AWS_PROFILE=anssi-admin ./deploy.sh`. This
>   requests the ACM certificate, writes the DNS records, and creates the
>   CloudFront distribution.
> - **Repeat deploys (content updates)** — `./deploy.sh` with the default
>   profile is enough: the certificate and distribution already exist, so
>   the run re-uploads files and verifies. (DNS-record write failures
>   degrade to the printed manual batches rather than aborting.)
>
> If a run is interrupted before the certificate is issued or the
> distribution exists, finish it with the capable profile; do not delete
> the half-provisioned resources — every stage resumes.

The script:

1. creates the `<domain>` bucket in `eu-north-1` (public read via
   bucket policy — the account's established website pattern; re-ensured
   on every run) and uploads the page with per-type `Content-Type` (the
   `apple-app-site-association` **must** be `application/json`) and
   conservative cache headers (`no-cache` for HTML, `max-age=300` for
   assets — the page is versionless). All S3 calls go through the
   **regional endpoint** — the global one can 307-redirect fresh
   regional buckets, and CloudFront passes origin redirects through to
   viewers;
2. requests/reuses the ACM certificate in `us-east-1` (CloudFront only
   accepts certs from there);
3. writes the DNS records — **if the profile can write Route 53**, it
   upserts them; if the zone is visible but a write is refused (or the
   zone is not visible at all), it writes `r53-acm-validation.json` and
   `r53-alias.json` next to the script and prints them, and you apply
   them with whatever credentials manage DNS for the zone. From inside
   `page/`:
   ```sh
   aws --profile <dns-profile> route53 change-resource-record-sets \
     --hosted-zone-id <ZONE_ID> --change-batch file://r53-acm-validation.json
   # after the certificate is ISSUED and the distribution exists:
   aws --profile <dns-profile> route53 change-resource-record-sets \
     --hosted-zone-id <ZONE_ID> --change-batch file://r53-alias.json
   ```
4. creates/reuses the CloudFront distribution (S3 origin on the regional
   endpoint, HTTPS redirect, ACM cert, `index.html` root) and waits for
   deployment;
5. verifies the live URLs require HTTP 200 with no redirect and the
   expected MIME — including `apple-app-site-association`.

The two `r53-*.json` and `cloudfront-config.json` files are generated at
run time — do not commit them.

## How `approve.northernpeaks.dev` was provisioned

Done on 2026-12-07 (passlane#103). It is also the recipe for a new
domain: the same steps, with `--domain`.

1. **The DNS zone.** A public Route 53 hosted zone for
   `northernpeaks.dev`, in the AWS account the script deploys to. The
   zone's own NS and SOA records are left as Route 53 created them; the
   four nameservers of its NS record were entered at the registrar
   (iwantmyname) in place of the registrar's own. Records served by the
   registrar's DNS stop being served at that point, so anything still
   needed is recreated in the zone first. Without the zone the script
   still provisions bucket, certificate and distribution, and degrades
   the DNS records to the manual `r53-*.json` batches.
2. **The first run**, with the capable profile, from inside `page/`:

   ```sh
   aws login --profile anssi-admin      # the session expires
   AWS_PROFILE=anssi-admin ./deploy.sh
   ```

   It requested the ACM certificate (DNS-validated through the zone),
   created the S3 bucket and the CloudFront distribution, and wrote the
   alias records. Both profiles must be the same AWS account
   (`aws --profile <name> sts get-caller-identity`).
3. **Repeat content deploys** are `./deploy.sh`, as for the first
   deployment — provided the default profile's user can write the new
   bucket. That was not recorded for this domain; if the upload is
   refused, run it with the capable profile and note here which it
   takes.

### What was verified

| Check | Result |
| ----- | ------ |
| Stage 5 of the script: 200 with no redirect, `apple-app-site-association` as `application/json` | Passed |
| `https://approve.northernpeaks.dev/test.html` | Green, after a content redeploy: two of its tests only held in node and failed in a browser (fixed in passlane#105) |
| Universal links: an approval link and a pairing link tapped in Notes, with a build from passlane-ios `main` | Each opens the app at the right step. They worked straight away — no wait for Apple's CDN and no developer-mode bypass was needed |
| `passlane approvals enroll` end to end on the default domain, including the hidden blob prompt (passlane#100) | Passed: the page was pinned, the paste stayed hidden and left nothing on screen |
| Pairing the app and enrolling a phone-held key from `passlane init` | Passed |
| The CLI's default links open the deployed page in a browser | Partly recorded. The `enroll.html` link did, in the enrollment above. An `approve.html` link (an approval request, `hwkey add --phone`) opened in a desktop browser was **not recorded**: the approval links of this run were tapped on the phone, where they open the app |

A link has to be **tapped** for this check — from Notes or Messages. A
link typed into Safari's address bar never opens an app. If a later
change to the association file does not seem to take, Apple's CDN is
caching it: wait, or bypass the CDN on a development build (Settings →
Developer → Associated Domains Development, with `?mode=developer` on
the entitlement's domain).

Only two kinds of link have a browser side: the `enroll.html` link of
`passlane approvals enroll`, and the `approve.html` link of an approval
request. On a phone with the app installed an `approve.html` link opens
the app instead, by design; the page is still reachable there with
long-press → Open in Safari. A `pair.html` link has none: no page is
served at that path, so in a browser it is an error page.

Found on the way, and tracked in the app's repo, not here: an approval
QR scanned with the iPhone's Camera opens the app without showing the
request (passlane-ios#79 — the same link tapped works), and a phone key
enrolled from the computer is not tried on the first open when the CLI
vault name differs from the file name (passlane-ios#78).

### The first deployment

`approve.anssipiirainen.com` stays deployed for now (decided
2026-12-07): enrollments made against it keep working, and nothing
depends on taking it down. No retirement date is set. When one is, an
approver pinned there has to be enrolled again on the canonical domain
first — the domain is part of the enrollment.

## After deploying

- open `https://<domain>/test.html` on desktop and on iOS Safari — the
  in-browser protocol self-test must pass;
- enroll from the Mac:

  ```sh
  passlane approvals enroll                                          # the canonical domain
  passlane approvals enroll --page https://approve.anssipiirainen.com   # the first deployment
  ```

  (or export `PASSLANE_APPROVAL_PAGE`) — the domain is pinned into the
  enrollment, which is why it must be decided **before** the first
  enroll. Pairing the iOS app needs no page deployment, but its links
  ride the same domain.
