- Fix: an alert that comes due for a channel while that channel is still sending an earlier one
  now goes out as soon as that delivery ends, instead of up to five seconds later at the next
  look at the outbox.
