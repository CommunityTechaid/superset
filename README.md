# superset

Superset configuration for TechAid: https://superset.communitytechaid.org.uk/

- `Dockerfile`: the official image plus the Postgres driver, the OAuth client and our config.
- `superset_config.py`: Auth0 sign-in, the Auth0 role to Superset role mapping, and security headers.
- `head_custom_extra.html`: words the login button "Sign in with your CTA account".
- `filters.py`: replaces an upstream file so that people who can access all queries see every saved query.

## Deploying

Merging to `main` builds an image and deploys it to `superset-testing`. Run the
`promote to production` workflow to point `superset-production` at the image testing is running.

## Changing the Superset version

A new version usually changes Superset's own metadata database. Neither deploy does that for you.
For each environment, testing first:

1. Back up the metadata database (`superset_uat` or `superset_prod`) with `pg_dump`.
2. Check that the environment's own login (`superset_uat` or `superset_prod`) owns the tables in it,
   or the upgrade can't alter them.
3. Re-diff `filters.py` against the new version's `superset/queries/saved_queries/filters.py`.
4. Using the new image, with the environment's own `SECRET_KEY` and `POSTGRES_*` values, run:

   ```bash
   superset db upgrade
   superset init
   ```

5. Deploy (testing) or promote (production) straight away: the old version may not work on the
   upgraded database.

To roll back, restore the backup and point the app at the previous image. Changing the image alone
is not enough.
