- Fix: a one-time password link no longer signs in an account that uses
  two-factor sign-in without its code. Setting the password through the link
  now leads to the code screen (`/login/code`), as signing in with the
  password does; before, the link alone gave a full session, so anyone who
  read the e-mailed link could take over the account without the
  authenticator app. Found in a security review.
