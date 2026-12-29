#!/usr/bin/env bash
# One-time setup so .github/workflows/deploy-examples.yml can deploy the example servers to Cloud Run
# without a stored key.
#
# Adds a Workload Identity Federation provider to the project's existing "github" pool that trusts GitHub
# Actions tokens only from JoeShook/udap-dotnet running in its "production" environment, a deploy service
# account those tokens can act as, and the private bucket that holds the servers' untracked files
# (tools/upload-deploy-files.sh fills it). Run it once, signed in to gcloud as a project owner. It is safe to
# re-run: steps whose resource already exists report that and carry on.
#
# The deploy account only starts Cloud Builds; the builds run as Cloud Build's own service account, which
# already builds and deploys these servers from developer machines. So the account needs no Cloud Run
# deploy rights of its own.
#
# Afterwards set the two repository variables it prints, create the "production" environment
# (Settings > Environments) with yourself as a required reviewer, and protect the deploy tags.

set -uo pipefail

PROJECT="${PROJECT:-udap-idp}"
REGION="${REGION:-us-west1}"
REPO="${REPO:-JoeShook/udap-dotnet}"
POOL="${POOL:-github}"
PROVIDER="${PROVIDER:-udap-dotnet}"
SA_NAME="${SA_NAME:-github-udap-dotnet-deploy}"
SA="$SA_NAME@$PROJECT.iam.gserviceaccount.com"
BUCKET="${BUCKET:-gs://udap-idp-deploy-files}"
DB_SETTINGS_SECRET="${DB_SETTINGS_SECRET:-udap_auth_appsettings}"
ACCOUNT_FLAG=${ACCOUNT:+--account=$ACCOUNT}

g() { gcloud $ACCOUNT_FLAG "$@"; }

PROJECT_NUMBER=$(g projects describe "$PROJECT" --format='value(projectNumber)') || exit 1

g services enable iamcredentials.googleapis.com sts.googleapis.com --project "$PROJECT"

# The pool exists already if UdapEd's deploy was set up; creating it again just reports that.
g iam workload-identity-pools create "$POOL" \
  --project "$PROJECT" --location global --display-name "GitHub Actions"

g iam workload-identity-pools providers create-oidc "$PROVIDER" \
  --project "$PROJECT" --location global --workload-identity-pool "$POOL" \
  --display-name "udap-dotnet deploys" \
  --issuer-uri "https://token.actions.githubusercontent.com" \
  --attribute-mapping "google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.environment=assertion.environment" \
  --attribute-condition "assertion.repository == '$REPO' && assertion.environment == 'production'"

g iam service-accounts create "$SA_NAME" \
  --project "$PROJECT" --display-name "GitHub Actions: deploy the udap-dotnet example servers"

# Tokens from the repo (already narrowed to the production environment above) may act as the deploy account.
g iam service-accounts add-iam-policy-binding "$SA" --project "$PROJECT" \
  --role roles/iam.workloadIdentityUser \
  --member "principalSet://iam.googleapis.com/projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/$POOL/attribute.repository/$REPO"

# Start builds, read the services (to note the revision serving before a deploy) and stream build logs.
# Not roles/viewer: project viewers can read every object in the project's buckets, private keys included.
for role in roles/cloudbuild.builds.editor roles/run.viewer roles/logging.viewer roles/serviceusage.serviceUsageConsumer; do
  g projects add-iam-policy-binding "$PROJECT" --member "serviceAccount:$SA" --role "$role" --condition None >/dev/null \
    && echo "Granted $role"
done

# gcloud builds submit uploads the source to the project's Cloud Build bucket.
g storage buckets add-iam-policy-binding "gs://${PROJECT}_cloudbuild" \
  --member "serviceAccount:$SA" --role roles/storage.objectAdmin >/dev/null \
  && echo "Granted objectAdmin on gs://${PROJECT}_cloudbuild"
g storage buckets add-iam-policy-binding "gs://${PROJECT}_cloudbuild" \
  --member "serviceAccount:$SA" --role roles/storage.legacyBucketReader >/dev/null \
  && echo "Granted legacyBucketReader on gs://${PROJECT}_cloudbuild"

# Before uploading, gcloud builds submit confirms the staging bucket belongs to the project by listing the
# project's buckets: bucket names and settings only, no object access. UdapEd's setup created this role.
g iam roles create udapedBuildSubmitter --project "$PROJECT" \
  --title "Submit UdapEd Cloud Builds (bucket lookup)" \
  --permissions storage.buckets.list,storage.buckets.get --quiet
g projects add-iam-policy-binding "$PROJECT" --member "serviceAccount:$SA" \
  --role "projects/$PROJECT/roles/udapedBuildSubmitter" --condition None >/dev/null \
  && echo "Granted the bucket lookup role"

# The servers' untracked files (certificates and private keys, never in git) live in their own bucket, which
# holds nothing else. The deploy account may read it; only project owners may write it.
g storage buckets create "$BUCKET" --project "$PROJECT" --location "$REGION" \
  --uniform-bucket-level-access --public-access-prevention
g storage buckets add-iam-policy-binding "$BUCKET" \
  --member "serviceAccount:$SA" --role roles/storage.objectViewer >/dev/null \
  && echo "Granted read of $BUCKET"

# Before a deploy the workflow migrates the authorization server's database: it connects through the Cloud SQL
# Auth Proxy and reads the connection string from the server's settings secret, and from no other secret.
g projects add-iam-policy-binding "$PROJECT" --member "serviceAccount:$SA" \
  --role roles/cloudsql.client --condition None >/dev/null \
  && echo "Granted roles/cloudsql.client"
g secrets add-iam-policy-binding "$DB_SETTINGS_SECRET" --project "$PROJECT" \
  --member "serviceAccount:$SA" --role roles/secretmanager.secretAccessor >/dev/null \
  && echo "Granted read of the secret $DB_SETTINGS_SECRET"

# The build runs as Cloud Build's service account; the deploy account must be allowed to start builds that
# run as it.
BUILD_SA=$(g builds get-default-service-account --project "$PROJECT" --format='value(serviceAccountEmail)')
BUILD_SA="${BUILD_SA##*/}"
if [[ "$BUILD_SA" == *@cloudbuild.gserviceaccount.com ]]; then
  # The legacy Cloud Build account is Google-managed and lives outside the project; using it needs no grant.
  echo "Builds run as the legacy Cloud Build account ($BUILD_SA); nothing to grant"
else
  g iam service-accounts add-iam-policy-binding "$BUILD_SA" --project "$PROJECT" \
    --member "serviceAccount:$SA" --role roles/iam.serviceAccountUser >/dev/null \
    && echo "Deploy account may run builds as $BUILD_SA"
fi

WIF_PROVIDER="projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/$POOL/providers/$PROVIDER"
echo
echo "Repository variables for $REPO:"
echo "  GCP_WIF_PROVIDER=$WIF_PROVIDER"
echo "  GCP_DEPLOY_SA=$SA"
echo
echo "Or with the gh CLI:"
echo "  gh variable set GCP_WIF_PROVIDER --repo $REPO --body \"$WIF_PROVIDER\""
echo "  gh variable set GCP_DEPLOY_SA --repo $REPO --body \"$SA\""
echo
echo "Then fill the bucket: tools/upload-deploy-files.sh auth-server (and idp, proxy-server)."
