- Fix: the state cookie of a Google or OpenID Connect sign-in is now named with the `__Host-`
  prefix over HTTPS and set for the whole site, like the session cookie. Before, it kept its bare
  name, so someone controlling a sibling subdomain could plant the state of their own sign-in in
  another person's browser and sign that browser in to their account, which then saw whatever the
  person entered. A sign-in started before the upgrade and finished after it asks to sign in
  again. Found in a security review.
