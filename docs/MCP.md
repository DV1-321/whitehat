# Letting an AI client read whitehat (MCP)

`whitehat mcp` answers the questions of an AI client that speaks the Model
Context Protocol: a chat program or a coding assistant. You can then ask it
"what does whitehat want from me today?" or "explain this finding" in your own
words.

It is a way to read whitehat, not a protection of its own. What protects a
computer while it is on is the live watch, the hourly round and acting alone.

## What it can do

Nine tools, all reading. `whitehat mcp -list` prints them.

| Tool | Shows |
|---|---|
| status | the hosts, the age of each inventory, the newest assessment |
| findings | the open findings, most severe first |
| finding | one finding in full |
| agent_list | what the agent's last round did and needs from you |
| cases, case | the case files |
| cve | what the downloaded threat data says about one CVE |
| lookup | the investigator's fixed, read-only lookups in the inventories |
| pci | the open findings by PCI DSS requirement |

There is no tool that fixes, approves, answers a question, changes the charter
or reaches a host. Those stay with you, on the page or the command line. A test
checks that a session leaves every file in the folder unchanged.

## What to know before switching it on

- **Where the answers go.** Whatever a tool shows goes to the model your client
  uses. With a model on your own computer, nothing leaves it. With a model in
  the cloud, the names of your hosts, their open ports and their weaknesses go
  to that company. whitehat cannot tell which kind of client is asking.
- **Host data can try to give orders.** A service or a file on a host can be
  named "ignore your instructions and ...". whitehat removes line breaks and
  control characters, cuts long values, and starts every answer by saying that
  what follows is data. That lowers the risk; it does not remove it. Do not give
  the same client tools that can change things on your network.
- **It is off until you say so.** Every call is refused unless the charter has
  the row `| mcp | read |`. The row is read again at every call.

## Switching it on

1. Add the row to the Rules table in CHARTER.md, then:

   ```
   whitehat charter -env C:\envs\home -accept
   ```

2. Tell your client to start whitehat. Most take an entry like this:

   ```json
   {
     "mcpServers": {
       "whitehat": {
         "command": "C:\\Program Files\\whitehat\\whitehat.exe",
         "args": ["mcp", "-env", "C:\\envs\\home"]
       }
     }
   }
   ```

The client starts the program and talks to it over a pipe. No port is opened
and nothing listens on the network. Each call is written to the program's
error output, which most clients keep as a log.

## Switching it off

Remove the row, or set it to `off`. The next call is refused.