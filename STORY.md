# Lateral Watch

No malware sample this time. No payload at all, actually -- just
metadata. Eighty-some connection records, who talked to whom, on
which port, for how long. That's what Northbeacon gets when a client
asks "did they move past the first machine," and it's usually enough,
if you're patient.

Most of the log is exactly what a normal office network looks like:
workstations hitting internal services, a database here, a mail
relay there, nothing that needed payload inspection to understand.

One line doesn't belong to that pattern. An address outside the
network, touching a host inside it for the first and only time. That
alone proves nothing -- it's one connection on a web port, unremarkable
on its own.

What matters is what that same internal host does immediately after.
And what the machine after that does, immediately after that. Three
hops, two ports that never once appear anywhere else in this log,
and a straight line from the internet to whatever sits at the end of
it.
