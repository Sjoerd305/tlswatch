- Fix: turning off two-factor sign-in under Account is refused while the settings cannot be read, with
  "The settings cannot be read, so two-factor sign-in cannot be turned off now". Before, a database
  error at that moment read as "no role must use TOTP", so a user whose role an administrator requires
  it for could remove their own second factor. Found in a security review.
