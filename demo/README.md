# Branding example: Quillmoor Works

An example of how far the branding settings of Kubidm go. It starts a published server image with the configuration of a
company, and takes pictures of the pages with and without it. Quillmoor Works is invented, and so are its people, apps
and addresses.

This branch is kept for testing. It is never merged into master.

## Run it again

1. Write the image tag into `demo/IMAGE`: `devel` (the newest master), or a release such as `1.13.0-rc.7`.
2. Commit that, or any other change, and push to `demo/branding-example`. Every push starts the workflow
   "Branding example". The button to start a workflow by hand works only for workflows that are on master.

A push whose last commit has `[skip ci]` in its message starts nothing. The next push without it does.

The step "Pull the image" prints the version and the commit of the image. If the image can't be pulled, the run fails:
it never uses another one.

## The pictures

They are in the artifact `pictures` of the run, for 7 days:

```bash
gh run list --branch demo/branding-example
gh run download <run> --name pictures --dir pictures
python demo/overview.py pictures overviews
```

There is one folder for each step: `plain` (no branding), `settings` (only `[branding]`), `css` (also `override.css`) and
`quiet` (also without the crab). The last command makes the six overviews. It needs Pillow and the Noto Sans font in
`/usr/share/fonts/noto`.

## Files

- `server.toml`, `branding/`: the settings, the logos and the favicon
- `css/`: `override.css` and its fonts
- `apps/`: the icons of the apps
- `commands.sh`: what an operator would run to get the same result
- `run.sh`: starts the server four times on the same data. `server/core/tests/ui/branding_demo.e2e.mjs` takes the
  pictures
- `assets.py`: draws the logos and icons

## Update from master

The pictures use the page tests of this branch. When pages changed on master, merge master into this branch:

```bash
git fetch origin
git switch demo/branding-example
git merge origin/master
git push
```

Never merge this branch into master, and don't open a pull request for it.
