- Fix: a browser that signed in to a local account before now gets a device cookie
  (`tlswatch_device`) that keeps its way in through a sign-in lockout, from any
  address. Before, only the address of the last good sign-in was spared, so anyone
  who knew a user's e-mail address could keep them out with five wrong passwords
  every 15 minutes as soon as they signed in from a new network. The cookie is
  sealed with the server key and ends with a new password, and wrong passwords
  from it count towards the same limit of 25 as the last good address. Found in a
  security review.
