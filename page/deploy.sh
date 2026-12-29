#!/usr/bin/env bash
# Deploy the passlane approval page to AWS S3 + CloudFront (passlane#60).
#
# Everything runs against the AWS profile in $AWS_PROFILE (default:
# anssipiirainen.com). The script is idempotent: re-running it only
# re-uploads changed files and waits out pending resources.
#
# The default domain is the canonical approve.northernpeaks.dev
# (passlane#84 — the CLI's default and the app's accept list); the first
# deployment at approve.anssipiirainen.com stays live and is deployed
# with --domain. First provisioning on a new domain needs a profile that
# can request certificates, write Route 53 and create distributions
# (e.g. AWS_PROFILE=anssi-admin); see deploy.md.
#
# Stages:
#   1. S3 bucket (eu-north-1, public read via bucket policy) + upload of
#      the site's files with correct Content-Type per file (the apple-app-
#      site-association MUST be application/json) and conservative
#      caching. The site is the pages, style.css, js/ and the association
#      file; whatever else the bucket holds afterwards is removed, so a
#      file that left the tree leaves the site with the next deploy.
#   2. ACM certificate in us-east-1 (CloudFront only accepts certs from
#      there), DNS-validated.
#   3. DNS records in Route 53: the ACM validation CNAME and the CloudFront
#      alias A/AAAA. If the profile cannot write Route 53 (the S3-www user
#      cannot), the script writes applicable change-batch files and prints
#      instructions instead of failing.
#   4. CloudFront: the response headers policy built from headers.json
#      (content policy, HSTS, Referrer-Policy, nosniff), the distribution
#      (S3 origin, ACM cert, HTTPS redirect, that policy), and an
#      invalidation of everything the distribution has cached.
#   5. Verification over HTTPS: the pages and the association file, the
#      response headers, /pair.html byte for byte, and that paths outside
#      the site are not served.
#
# Usage: ./deploy.sh [--page-dir DIR] [--domain NAME]
set -euo pipefail

PROFILE="${AWS_PROFILE:-anssipiirainen.com}"
REGION="eu-north-1"              # S3 bucket region (matches the main site)
CERT_REGION="us-east-1"          # CloudFront certs must live here
DOMAIN="approve.northernpeaks.dev"
PAGE_DIR="$(cd "$(dirname "$0")" && pwd)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --page-dir) PAGE_DIR="$2"; shift 2 ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
# Normalize: a trailing slash in --page-dir would defeat the key-prefix
# stripping in upload() and land every file under a bogus S3 prefix.
while [[ "$PAGE_DIR" == */ ]]; do PAGE_DIR="${PAGE_DIR%/}"; done
# Scratch files of this run (lists, CloudFront configurations).
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# The upload decides what stays in the bucket, so a directory that is not
# the page must stop here, before anything is uploaded or removed.
SITE_PAGES=(index.html approve.html enroll.html pair.html test.html)
for required in "${SITE_PAGES[@]}" style.css headers.json \
                .well-known/apple-app-site-association; do
  if [[ ! -f "$PAGE_DIR/$required" ]]; then
    echo "$PAGE_DIR is not the page directory: it has no $required" >&2
    exit 2
  fi
done
# The same for what the pages load: every script and stylesheet a page
# names, and every module a script imports, has to be in the directory.
# A site with a page whose script is missing must not replace a whole one.
if ! python3 - "$PAGE_DIR" <<'PYEOF'
import os, re, sys
root = sys.argv[1]
missing = []
def need(path, by):
    if not os.path.isfile(os.path.join(root, path)):
        missing.append(f"{path} (loaded by {by})")
pages = sorted(n for n in os.listdir(root) if n.endswith(".html"))
for name in pages:
    html = open(os.path.join(root, name), encoding="utf-8").read()
    for ref in re.findall(r'<(?:script|link)\b[^>]*\b(?:src|href)="\./([^"#?]+)"', html):
        need(ref, name)
js = os.path.join(root, "js")
for name in sorted(os.listdir(js)) if os.path.isdir(js) else []:
    if name.endswith(".js"):
        text = open(os.path.join(js, name), encoding="utf-8").read()
        for ref in re.findall(r'(?:from|import)\s*\(?\s*"\./([^"]+\.js)"', text):
            need("js/" + ref, "js/" + name)
for m in missing:
    print(f"{root} is not a whole page directory: it has no {m}", file=sys.stderr)
sys.exit(1 if missing else 0)
PYEOF
then
  exit 2
fi
# Only the pages named in SITE_PAGES and style.css are the site's files at
# the top of the directory. Another page or stylesheet found there is not
# uploaded unnoticed: it is added to the list (and to the closing checks
# and tests/serve.mjs), or it does not belong in the directory.
for f in "$PAGE_DIR"/*.html "$PAGE_DIR"/*.css; do
  name="${f##*/}"
  known=0
  for page in "${SITE_PAGES[@]}" style.css; do
    [[ "$name" == "$page" ]] && known=1
  done
  if [[ "$known" -eq 0 ]]; then
    echo "$PAGE_DIR has $name, which is not one of the site's files (SITE_PAGES in $0)" >&2
    exit 2
  fi
done
# The response headers are read here too: a headers.json the policy cannot
# be built from ends the run before the bucket is touched.
POLICY_NAME="passlane-approval-page-${DOMAIN//./-}"
(
python3 - "$PAGE_DIR/headers.json" "$POLICY_NAME" > "$WORK/headers-policy.json" <<'PYEOF'
import json, re, sys
headers = json.load(open(sys.argv[1]))
security = {}
for name, value in headers.items():
    if name == "Content-Security-Policy":
        security["ContentSecurityPolicy"] = {"Override": True, "ContentSecurityPolicy": value}
    elif name == "Strict-Transport-Security":
        parts = [p.strip().lower() for p in value.split(";")]
        age = re.fullmatch(r"max-age=(\d+)", parts[0])
        if not age or set(parts[1:]) - {"includesubdomains", "preload"}:
            sys.exit(f"headers.json: cannot read Strict-Transport-Security '{value}'")
        security["StrictTransportSecurity"] = {
            "Override": True,
            "IncludeSubdomains": "includesubdomains" in parts,
            "Preload": "preload" in parts,
            "AccessControlMaxAgeSec": int(age.group(1)),
        }
    elif name == "Referrer-Policy":
        security["ReferrerPolicy"] = {"Override": True, "ReferrerPolicy": value}
    elif name == "X-Content-Type-Options" and value == "nosniff":
        security["ContentTypeOptions"] = {"Override": True}
    else:
        sys.exit(f"headers.json: no CloudFront setting is known for '{name}: {value}'")
json.dump({
    "Name": sys.argv[2],
    "Comment": "passlane approval page: the headers of page/headers.json",
    "SecurityHeadersConfig": security,
}, sys.stdout, indent=2)
PYEOF
) || exit 2
BUCKET="$DOMAIN"
export AWS_PROFILE="$PROFILE"
# Regional S3 endpoint: the global endpoint can answer 307 redirects for
# freshly created regional buckets while routing propagates, and CloudFront
# passes origin redirects through to viewers (breaking the AASA
# no-redirect requirement and stage 5).
S3_EP=(--endpoint-url "https://s3.${REGION}.amazonaws.com")

log() { printf '\n==> %s\n' "$*"; }

# ---------------------------------------------------------------------------
# Stage 1: bucket + upload
# ---------------------------------------------------------------------------
log "Stage 1: S3 bucket $BUCKET ($REGION)"
if ! aws s3api "${S3_EP[@]}" head-bucket --bucket "$BUCKET" 2>/dev/null; then
  aws s3api "${S3_EP[@]}" create-bucket \
    --bucket "$BUCKET" \
    --region "$REGION" \
    --create-bucket-configuration "LocationConstraint=$REGION" >/dev/null
  echo "bucket created"
else
  echo "bucket exists"
fi
# Access setup runs on EVERY pass: a run interrupted between bucket
# creation and these calls would otherwise leave an "existing" bucket
# half-provisioned and CloudFront's anonymous origin returning 403s.
# (ACL-free bucket policy — works with the modern BucketOwnerEnforced
# default; matches the account's website pattern. Both calls idempotent.)
aws s3api "${S3_EP[@]}" put-public-access-block --bucket "$BUCKET" \
  --public-access-block \
  BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false
aws s3api "${S3_EP[@]}" put-bucket-policy --bucket "$BUCKET" --policy "{
  \"Version\": \"2012-10-17\",
  \"Statement\": [{
    \"Sid\": \"PublicReadGetObject\",
    \"Effect\": \"Allow\",
    \"Principal\": \"*\",
    \"Action\": \"s3:GetObject\",
    \"Resource\": \"arn:aws:s3:::$BUCKET/*\"
  }]
}"
echo "public read access ensured"

log "Uploading $PAGE_DIR -> s3://$BUCKET/"
: > "$WORK/uploaded"
upload() { # upload <path> <content-type> <cache-control>
  local path="$1" type="$2" cache="$3" key="${1#"$PAGE_DIR"/}"
  aws s3 "${S3_EP[@]}" cp "$path" "s3://$BUCKET/$key" \
    --content-type "$type" --cache-control "$cache" >/dev/null
  printf '%s\0' "$key" >> "$WORK/uploaded"
  echo "  $key ($type, $cache)"
}
# The site's files, and no others of the directory: the pages of
# SITE_PAGES and the stylesheet at the top, the scripts in js/, the
# association file. Tests,
# documentation, this script and its configuration are not the site. A
# new kind of file is added here and to tests/serve.mjs, which serves
# the same set locally.
site_files() {
  local page
  for page in "${SITE_PAGES[@]}" style.css; do
    printf '%s\0' "$PAGE_DIR/$page"
  done
  find "$PAGE_DIR/js" -maxdepth 1 -type f -name '*.js' -print0
  find "$PAGE_DIR/.well-known" -maxdepth 1 -type f -name 'apple-app-site-association' -print0
}
# Listed before the first upload: a directory the list cannot be made
# for ends the run here, with the bucket as it was.
site_files > "$WORK/site-files"
# The page is versionless: keep everything short-lived so fixes propagate.
HTML_CACHE="no-cache"
ASSET_CACHE="max-age=300"
while IFS= read -r -d '' f; do
  case "$f" in
    *.html)    upload "$f" "text/html; charset=utf-8" "$HTML_CACHE" ;;
    *.js)      upload "$f" "text/javascript; charset=utf-8" "$ASSET_CACHE" ;;
    *.css)     upload "$f" "text/css; charset=utf-8" "$ASSET_CACHE" ;;
    */apple-app-site-association)
               # iOS fetchers reject the AASA unless it is exactly this
               # content type, served without a redirect.
               upload "$f" "application/json" "$ASSET_CACHE" ;;
  esac
done < "$WORK/site-files"

# What the bucket holds beyond the files just uploaded is removed: a
# file that left the tree, a generated file an earlier run uploaded.
# Without this the origin would go on serving it at its old address.
log "Removing what the tree no longer has"
# (The CLI follows the listing's continuation tokens itself, and with
# JSON output the query is applied to all pages together: every key of
# the bucket is in the answer, however many there are.)
aws s3api "${S3_EP[@]}" list-objects-v2 --bucket "$BUCKET" \
  --query 'Contents[].Key' --output json > "$WORK/remote.json"
python3 - "$WORK/remote.json" "$WORK/uploaded" > "$WORK/stale" <<'PYEOF'
import json, sys
remote = json.load(open(sys.argv[1])) or []
uploaded = {k for k in open(sys.argv[2], encoding="utf-8").read().split("\0") if k}
if "index.html" not in uploaded:
    sys.exit("nothing of the site was uploaded; the bucket is left as it is")
sys.stdout.write("".join(k + "\0" for k in sorted(set(remote) - uploaded)))
PYEOF
REMOVED=0
while IFS= read -r -d '' key; do
  aws s3api "${S3_EP[@]}" delete-object --bucket "$BUCKET" --key "$key" >/dev/null
  echo "  removed $key"
  REMOVED=$((REMOVED+1))
done < "$WORK/stale"
echo "$REMOVED removed"

# ---------------------------------------------------------------------------
# Stage 2: ACM certificate (us-east-1)
# ---------------------------------------------------------------------------
log "Stage 2: ACM certificate for $DOMAIN ($CERT_REGION)"
# Reuse only recoverable certificates: terminal statuses (FAILED,
# VALIDATION_TIMED_OUT, EXPIRED) would make a resumed provisioning wait
# forever on a certificate that can never issue; request a fresh one
# instead.
CERT_ARN="$(aws acm list-certificates --region "$CERT_REGION" --output text \
  --query "CertificateSummaryList[?DomainName=='$DOMAIN' && (Status=='ISSUED' || Status=='PENDING_VALIDATION')].CertificateArn | [0]")"
if [[ -z "$CERT_ARN" || "$CERT_ARN" == "None" ]]; then
  CERT_ARN="$(aws acm request-certificate --region "$CERT_REGION" \
    --domain-name "$DOMAIN" --validation-method DNS \
    --query 'CertificateArn' --output text)"
  echo "requested: $CERT_ARN"
else
  echo "existing:  $CERT_ARN"
fi

for _ in $(seq 1 30); do
  VALIDATION="$(aws acm describe-certificate --region "$CERT_REGION" \
    --certificate-arn "$CERT_ARN" \
    --query 'Certificate.DomainValidationOptions[0].ResourceRecord' \
    --output json 2>/dev/null || echo null)"
  [[ "$VALIDATION" != "null" && -n "$VALIDATION" ]] && break
  sleep 5
done

# ---------------------------------------------------------------------------
# Stage 3: DNS (Route 53 if writable, otherwise instructions)
# ---------------------------------------------------------------------------
log "Stage 3: DNS records"
# Exact public-zone match: list-hosted-zones-by-name returns a sorted
# listing starting at the name, not a filter — an unrelated or private
# zone with a matching name must not be selected (its records could never
# publicly validate the certificate). No exact public match falls back to
# the manual batches, like a denied Route 53.
ZONE_NAME="${DOMAIN#*.}."
ZONE_ID="$(aws route53 list-hosted-zones-by-name \
  --dns-name "${DOMAIN#*.}" --output text \
  --query "HostedZones[?Name=='$ZONE_NAME' && Config.PrivateZone==\`false\`].Id | [0]" 2>/dev/null || true)"
ZONE_ID="${ZONE_ID##*/}"

if [[ -n "$ZONE_ID" && "$ZONE_ID" != "None" ]]; then
  echo "Route 53 zone $ZONE_ID is writable with this profile; creating records."
else
  echo "Route 53 is not accessible with profile $PROFILE."
  echo "Change-batch files are written next to this script; apply them with a"
  echo "profile/account that manages DNS for ${DOMAIN#*.} (console or CLI),"
  echo "then re-run this script."
fi

CERT_NAME="$(printf '%s' "$VALIDATION" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Name"])')"
CERT_VALUE="$(printf '%s' "$VALIDATION" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Value"])')"

upsert_record() { # upsert_record <zone> <file> <name> <type> <value>
  local zone="$1" file="$2" name="$3" type="$4" value="$5"
  python3 - "$file" "$name" "$type" "$value" <<'PYEOF'
import json, sys
path, name, rtype, value = sys.argv[1:5]
batch = {"Comment": "passlane approval page", "Changes": [{"Action": "UPSERT",
    "ResourceRecordSet": {"Name": name, "Type": rtype, "TTL": 300,
    "ResourceRecords": [{"Value": value}]}}]}
open(path, "w").write(json.dumps(batch, indent=2))
PYEOF
  if [[ -n "$zone" && "$zone" != "None" ]]; then
    # Zone visibility does not imply record-write permission; a failed
    # write must fall back to the manual batch, not abort the deploy.
    if aws route53 change-resource-record-sets --hosted-zone-id "$zone" \
      --change-batch "file://$file" >/dev/null 2>&1; then
      echo "  created $name $type"
    else
      echo "  pending (manual): $name $type -> $value  [$file]"
      echo "  (this profile can see the zone but not write records)"
    fi
  else
    echo "  pending (manual): $name $type -> $value  [$file]"
  fi
}

CERT_BATCH="$PAGE_DIR/r53-acm-validation.json"
upsert_record "$ZONE_ID" "$CERT_BATCH" "$CERT_NAME" CNAME "$CERT_VALUE"

# ---------------------------------------------------------------------------
# Stage 4: CloudFront distribution
# ---------------------------------------------------------------------------
log "Stage 4: waiting for certificate to be ISSUED (ACM validation)..."
aws acm wait certificate-validated --region "$CERT_REGION" --certificate-arn "$CERT_ARN"
echo "certificate issued"

# The response headers of every answer: a content policy that allows the
# site's own scripts and styles and nothing else, no framing, HTTPS only,
# no referrer, no content-type guessing. headers.json is the one place
# they are written down; tests/serve.mjs sends the same ones locally.
log "Response headers policy"
# The policy is looked up by name. This listing comes in pages that the
# CLI does not follow on its own, so each page is asked for by its marker
# until the name is found or the listing ends.
POLICY_ID=""
MARKER=""
while :; do
  if [[ -n "$MARKER" ]]; then
    aws cloudfront list-response-headers-policies --type custom --marker "$MARKER" \
      --output json > "$WORK/policies.json"
  else
    aws cloudfront list-response-headers-policies --type custom \
      --output json > "$WORK/policies.json"
  fi
  python3 - "$WORK/policies.json" "$POLICY_NAME" > "$WORK/policies.found" <<'PYEOF'
import json, sys
listing = json.load(open(sys.argv[1])).get("ResponseHeadersPolicyList") or {}
found = [i["ResponseHeadersPolicy"]["Id"] for i in listing.get("Items") or []
         if i["ResponseHeadersPolicy"]["ResponseHeadersPolicyConfig"]["Name"] == sys.argv[2]]
print(found[0] if found else "")
print(listing.get("NextMarker") or "")
PYEOF
  { IFS= read -r POLICY_ID; IFS= read -r MARKER; } < "$WORK/policies.found"
  if [[ -n "$POLICY_ID" || -z "$MARKER" ]]; then break; fi
done
if [[ -z "$POLICY_ID" || "$POLICY_ID" == "None" ]]; then
  POLICY_ID="$(aws cloudfront create-response-headers-policy \
    --response-headers-policy-config "file://$WORK/headers-policy.json" \
    --query 'ResponseHeadersPolicy.Id' --output text)"
  echo "created: $POLICY_ID ($POLICY_NAME)"
else
  # An existing policy is updated only when headers.json has changed, so
  # a content-only deploy stays read-only here.
  aws cloudfront get-response-headers-policy --id "$POLICY_ID" --output json > "$WORK/headers-policy-live.json"
  POLICY_ETAG="$(python3 - "$WORK/headers-policy-live.json" "$WORK/headers-policy.json" <<'PYEOF'
import json, sys
live = json.load(open(sys.argv[1]))
wanted = json.load(open(sys.argv[2]))
have = live["ResponseHeadersPolicy"]["ResponseHeadersPolicyConfig"].get("SecurityHeadersConfig") or {}
if have != wanted["SecurityHeadersConfig"]:
    print(live["ETag"])
PYEOF
)"
  if [[ -n "$POLICY_ETAG" ]]; then
    aws cloudfront update-response-headers-policy --id "$POLICY_ID" --if-match "$POLICY_ETAG" \
      --response-headers-policy-config "file://$WORK/headers-policy.json" >/dev/null
    echo "updated: $POLICY_ID ($POLICY_NAME)"
  else
    echo "existing: $POLICY_ID ($POLICY_NAME)"
  fi
fi

log "CloudFront distribution for $DOMAIN"
# Guard Aliases.Items against null (distributions without aliases).
DIST_ID="$(aws cloudfront list-distributions --output text \
  --query "DistributionList.Items[?Aliases.Items != null && contains(Aliases.Items, '$DOMAIN')].Id | [0]")"
if [[ -z "$DIST_ID" || "$DIST_ID" == "None" ]]; then
  cat > "$WORK/cloudfront-config.json" <<EOF
{
  "CallerReference": "passlane-approve-$DOMAIN-$(date +%s)",
  "Comment": "passlane approval page ($DOMAIN)",
  "Enabled": true,
  "DefaultRootObject": "index.html",
  "Aliases": {"Quantity": 1, "Items": ["$DOMAIN"]},
  "Origins": {"Quantity": 1, "Items": [{
    "Id": "S3-$BUCKET",
    "DomainName": "$BUCKET.s3.$REGION.amazonaws.com",
    "S3OriginConfig": {"OriginAccessIdentity": ""}
  }]},
  "DefaultCacheBehavior": {
    "TargetOriginId": "S3-$BUCKET",
    "ViewerProtocolPolicy": "redirect-to-https",
    "AllowedMethods": {
      "Quantity": 2,
      "Items": ["GET", "HEAD"],
      "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}
    },
    "CachePolicyId": "658327ea-f89d-4fab-a63d-7e88639e58f6",
    "ResponseHeadersPolicyId": "$POLICY_ID",
    "Compress": true
  },
  "ViewerCertificate": {
    "ACMCertificateArn": "$CERT_ARN",
    "SSLSupportMethod": "sni-only",
    "MinimumProtocolVersion": "TLSv1.2_2021"
  },
  "HttpVersion": "http2",
  "PriceClass": "PriceClass_100"
}
EOF
  DIST_ID="$(aws cloudfront create-distribution \
    --distribution-config "file://$WORK/cloudfront-config.json" \
    --query 'Distribution.Id' --output text)"
  echo "created: $DIST_ID"
else
  echo "existing: $DIST_ID"
  # A replaced certificate (expired/failed before) must actually be
  # installed: leaving the distribution pointed at the dead ARN keeps
  # HTTPS broken after "recovery". The same goes for the response headers
  # policy: a distribution made before it existed gets it here. Content-
  # only deploys (same certificate, same policy) stay read-only.
  aws cloudfront get-distribution-config --id "$DIST_ID" --output json > "$WORK/distribution.json"
  CHANGES="$(python3 - "$WORK/distribution.json" "$WORK/cloudfront-config.json" "$CERT_ARN" "$POLICY_ID" <<'PYEOF'
import json, sys
src, out, arn, policy = sys.argv[1:5]
cfg = json.load(open(src))["DistributionConfig"]
changes = []
if cfg["ViewerCertificate"].get("ACMCertificateArn") != arn:
    changes.append(f"certificate {cfg['ViewerCertificate'].get('ACMCertificateArn')} -> {arn}")
    cfg["ViewerCertificate"]["ACMCertificateArn"] = arn
behavior = cfg["DefaultCacheBehavior"]
if behavior.get("ResponseHeadersPolicyId") != policy:
    changes.append(f"response headers policy {behavior.get('ResponseHeadersPolicyId') or '(none)'} -> {policy}")
    behavior["ResponseHeadersPolicyId"] = policy
json.dump(cfg, open(out, "w"), indent=2)
print("; ".join(changes))
PYEOF
)"
  if [[ -n "$CHANGES" ]]; then
    echo "updating distribution: $CHANGES"
    ETAG="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ETag"])' "$WORK/distribution.json")"
    aws cloudfront update-distribution --id "$DIST_ID" --if-match "$ETAG" \
      --distribution-config "file://$WORK/cloudfront-config.json" >/dev/null
  fi
fi

DIST_DOMAIN="$(aws cloudfront get-distribution --id "$DIST_ID" \
  --query 'Distribution.DomainName' --output text)"

ALIAS_BATCH="$PAGE_DIR/r53-alias.json"
ALIAS_TARGET="$DIST_DOMAIN"
upsert_alias() {
  python3 - "$ALIAS_BATCH" "$DOMAIN" "$ALIAS_TARGET" <<'PYEOF'
import json, sys
path, domain, target = sys.argv[1:4]
batch = {"Comment": "passlane approval page alias", "Changes": [
  {"Action": "UPSERT", "ResourceRecordSet": {
    "Name": domain, "Type": "A", "AliasTarget": {
      "HostedZoneId": "Z2FDTNDATAQYW2", "DNSName": target,
      "EvaluateTargetHealth": False}}}]}
open(path, "w").write(json.dumps(batch, indent=2))
PYEOF
  if [[ -n "$ZONE_ID" && "$ZONE_ID" != "None" ]]; then
    if aws route53 change-resource-record-sets --hosted-zone-id "$ZONE_ID" \
      --change-batch "file://$ALIAS_BATCH" >/dev/null 2>&1; then
      echo "  created alias $DOMAIN -> $ALIAS_TARGET"
    else
      echo "  pending (manual): alias $DOMAIN -> $ALIAS_TARGET  [$ALIAS_BATCH]"
      echo "  (this profile can see the zone but not write records)"
    fi
  else
    echo "  pending (manual): alias $DOMAIN -> $ALIAS_TARGET  [$ALIAS_BATCH]"
  fi
}
upsert_alias

log "Waiting for CloudFront deployment..."
aws cloudfront wait distribution-deployed --id "$DIST_ID"
echo "deployed"

# The distribution keeps what it fetched for as long as the files' cache
# headers allow. After an upload, and above all after a removal, that is
# thrown away, so every edge asks the bucket again.
log "Invalidating the distribution's cache"
if ! INVALIDATION_ID="$(aws cloudfront create-invalidation --distribution-id "$DIST_ID" \
  --paths '/*' --query 'Invalidation.Id' --output text)"; then
  echo "Profile $PROFILE cannot invalidate distribution $DIST_ID." >&2
  echo "The files are uploaded; run this script again with a profile that can (see deploy.md)." >&2
  exit 1
fi
aws cloudfront wait invalidation-completed --distribution-id "$DIST_ID" --id "$INVALIDATION_ID"
echo "invalidated ($INVALIDATION_ID)"

# ---------------------------------------------------------------------------
# Stage 5: verification
# ---------------------------------------------------------------------------
log "Stage 5: verifying https://$DOMAIN/"
URL="https://$DOMAIN"
# The answer to a HEAD request, as "status", "location" and the headers.
# Through an HTTPS proxy curl prepends the proxy's own
# "HTTP/1.1 200 Connection established" — the FINAL status line is the
# origin's, and it is what a browser would actually see.
head_of() { curl -sSI "$URL$1" | tr -d '\r'; }
status_of() { awk '/^HTTP/{s=$2} END{print s}'; }
check() { # check <path> <expected-content-type>
  local headers status ct location
  headers="$(head_of "$1")"
  status="$(printf '%s\n' "$headers" | status_of)"
  location="$(printf '%s\n' "$headers" | awk 'tolower($1)=="location:"{print $2}')"
  ct="$(printf '%s\n' "$headers" | awk 'tolower($1)=="content-type:"{print $2}')"
  if [[ "$status" != "200" ]]; then
    echo "  FAIL $1 (HTTP $status, want 200)"
    return 1
  fi
  if [[ -n "$location" ]]; then
    echo "  FAIL $1 (redirects to $location; the site must answer directly)"
    return 1
  fi
  if [[ "$ct" == "$2"* ]]; then
    echo "  OK   $1 ($status, $ct)"
  else
    echo "  FAIL $1 (got: '$ct', want: '$2')"
    return 1
  fi
}
check_headers() { # check_headers <path>: every header of headers.json, with its value
  head_of "$1" | python3 -c '
import json, sys
wanted = json.load(open(sys.argv[1]))
got = {}
for line in sys.stdin.read().splitlines():
    name, sep, value = line.partition(":")
    if sep:
        got[name.strip().lower()] = value.strip()
bad = [n for n, v in wanted.items() if got.get(n.lower()) != v]
for n in bad:
    print(f"  FAIL {sys.argv[2]} ({n}: got {got.get(n.lower())!r}, want {wanted[n]!r})")
if not bad:
    print(f"  OK   {sys.argv[2]} (" + ", ".join(wanted) + ")")
sys.exit(1 if bad else 0)
' "$PAGE_DIR/headers.json" "$1"
}
check_same() { # check_same <path>: what is served is the tree's file, byte for byte
  if curl -sS "$URL$1" | cmp -s - "$PAGE_DIR$1"; then
    echo "  OK   $1 (the tree's file, byte for byte)"
  else
    echo "  FAIL $1 (what is served differs from $PAGE_DIR$1)"
    return 1
  fi
}
check_gone() { # check_gone <path>: a path outside the site is not served
  local status
  status="$(head_of "$1" | status_of)"
  if [[ "$status" == "200" ]]; then
    echo "  FAIL $1 (HTTP 200; it is not part of the site and must not be served)"
    return 1
  fi
  # No answer at all says nothing about what the site serves.
  if [[ ! "$status" =~ ^[0-9][0-9][0-9]$ ]]; then
    echo "  FAIL $1 (no answer to judge by)"
    return 1
  fi
  echo "  OK   $1 (not served: HTTP $status)"
}
FAILURES=0
check "/" "text/html" || FAILURES=$((FAILURES+1))
for page in "${SITE_PAGES[@]}"; do
  check "/$page" "text/html" || FAILURES=$((FAILURES+1))
done
check "/.well-known/apple-app-site-association" "application/json" || FAILURES=$((FAILURES+1))
# The headers come from the distribution, so one page, one script and
# the fixed pairing page show that every kind of answer carries them.
for path in / /pair.html /js/approve.js; do
  check_headers "$path" || FAILURES=$((FAILURES+1))
done
# A pairing link opened in a browser gets this fixed page and nothing
# that could read the link.
check_same "/pair.html" || FAILURES=$((FAILURES+1))
# Files of the directory that are not the site, and what this run
# removed from the bucket.
for path in /headers.json /package.json /deploy.sh /tests/run.mjs /cloudfront-config.json; do
  check_gone "$path" || FAILURES=$((FAILURES+1))
done
while IFS= read -r -d '' key; do
  check_gone "/$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1]))' "$key")" \
    || FAILURES=$((FAILURES+1))
done < "$WORK/stale"

if [[ "$FAILURES" -eq 0 ]]; then
  echo ""
  echo "Deployed: $URL"
  echo "Enroll the page with: passlane approvals enroll --page $URL"
  echo "Pair the app with:    passlane approvals pair --page $URL"
  exit 0
else
  echo "$FAILURES check(s) failed" >&2
  exit 1
fi
