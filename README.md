# bottled-mealie

[Mealie](https://mealie.io), the self-hosted recipe manager and meal planner,
packaged as a Cloud in a Bottle app.

## What you get

- Mealie at `https://mealie.<your-zone>/`.
- **No separate login.** As the zone owner you're signed in to Mealie as its
  admin automatically. Your Mealie account uses your Cloud in a Bottle
  username.
- **US units and common foods pre-loaded** on a new install (cup, tablespoon,
  pound, … and ~580 foods grouped for shopping lists), so ingredient parsing
  and shopping lists work out of the box.
- **Public recipe links work for anyone.** Mark a recipe public (or use
  *Share* to make a share link) and people without an account can open it.
  Everything else stays private to you.

## Sharing with other people

Open self-signup is off. To give someone their own account, invite them from
Mealie's admin pages (*Admin → Users*).

## Apps and integrations

Mealie's API is reachable at `https://mealie.<your-zone>/api/`, so mobile apps,
the recipe-import bookmarklet and tools like n8n work with a Mealie API token.
Create one under your Mealie profile → *API Tokens*.

## Your data

Recipes, images and the database live in the app's data directory
(`/data/app_data/mealie/`) and survive updates and restarts.

That directory also holds `admin-credentials.txt`, the generated password the
automatic sign-in uses. Anyone who can read it can sign in to Mealie as you,
so be careful about giving other apps full access to all app data.

## If automatic sign-in stops working

That happens if you change the admin password inside Mealie. Put the new
password into `admin-credentials.txt` (the `MEALIE_PASSWORD='…'` line) and
reload the page.

## Forking

The app installs a signed prebuilt image built by this repo's CI. To run your
own changes, comment out `prebuilt_image` in `cloudinabottle.toml` so your
instance builds the `Dockerfile` instead. Implementation notes live in the
comments of `auth_proxy.py`, `bootstrap_admin.py` and `start.sh`.
