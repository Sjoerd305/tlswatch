- Fix: a single sign-on whose role claim changes the user's role no longer undoes an admin's change made at
  the same moment. Before, the sign-in wrote the new role together with the name, login method and "enabled" it
  had read a moment earlier, so an admin who disabled the user or switched their login method while they were
  signing in could find the account enabled again, back on single sign-on and signed in. The role claim now
  changes only the role, and only of a user still enabled with that provider; otherwise the sign-in is refused.
  Found in a security review.
