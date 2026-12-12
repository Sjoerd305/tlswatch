- Fix: sign-in attempts sent at the same time no longer get past the lockout. The lock after
  five failures and the limit of 20 failures per address were read before the password or code
  was checked and counted only after it, so a burst of parallel `POST /login` or
  `POST /login/code` requests had every guess checked before the first failure locked the
  account; that let someone who knew a password try many two-factor codes per lock instead of
  five. An attempt being checked now counts towards both limits before its check. Found in a
  security review.
