- Fix: when an account with two-factor sign-in is waiting for its code at
  `/login/code`, changing the password now ends that sign-in. Before,
  someone who had signed in with the old password could still finish with a
  code for up to 5 minutes after the owner changed it or an admin reset it.
  Now they are sent back to the sign-in page with "The sign-in attempt
  expired". Found in a security review.
