- Fix: API tokens no longer outlast the credentials they were made under. Setting a password
  through a one-time link revokes the user's API tokens, with "Revoke my API tokens" on the link's
  page, ticked by default, when they have any; switching a user to another login method under
  Settings › Users revokes them as it already ended the sessions; and a single sign-on refused
  because the role claim puts the user in none of the role groups ends their sessions and revokes
  their tokens, audited as `user.update`, except for the last enabled admin. Before, a token made by
  someone who once had the account kept working after these resets, up to the old admin role for a
  token without expiry. Found in a security review.
