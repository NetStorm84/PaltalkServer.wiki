# Paltalk 5.x Protocol Documentation

> **Disclaimer**: This documentation is provided for **educational and historical research purposes only**. It documents a legacy protocol from software that is over 20 years old and no longer in use. This information is intended for those interested in software archaeology, protocol analysis, and understanding early 2000s chat application design. Do not use this information for any malicious purposes.

## Overview

This document describes the network protocol used by **Paltalk version 5.x** (circa 2002). Paltalk was a popular voice and text chat application that allowed users to join chat rooms, send instant messages, and participate in voice conversations.

The protocol analysis was performed through static reverse engineering of the Paltalk.exe binary.

---

## Packet Structure

All packets follow a consistent 6-byte header format:

| Offset | Size | Description |
|--------|------|-------------|
| 0-1 | 2 bytes | Opcode (big-endian) |
| 2-3 | 2 bytes | Flags (big-endian) |
| 4-5 | 2 bytes | Payload size (big-endian) |

The payload immediately follows the header.

---

## Opcode Reference

### Authentication & Session

| Opcode | Hex | Description |
|--------|-----|-------------|
| -79 | 0xFFB1 | Authentication challenge (same as 1140) |
| 100 | 0x64 | Server hello / handshake |
| 1140 | 0x474 | Authentication challenge - server sends challenge, client responds with encrypted password |
| 410 | 0x19A | User profile/settings response (login data) |
| 412 | 0x19C | Group list data (login data) |

### Messaging

| Opcode | Hex | Description |
|--------|-----|-------------|
| 20 | 0x14 | Instant message received |
| 26 | 0x1A | Palprofiles message |
| 120 | 0x78 | Server notification message |
| 660 | 0x294 | New-style instant message (extended format) |

### Buddy List & User Search

| Opcode | Hex | Description |
|--------|-----|-------------|
| -69 | 0xFFBB | Search result - user not found |
| -67 | 0xFFBD | Buddy list - offline users update |
| -65 | 0xFFBF | Search results (user profile data) |
| 67 | 0x43 | Buddy list - online users update |
| 68-69 | 0x44-0x45 | Search results - user profile data |
| 200 | 0xC8 | Future user status update |
| 201 | 0xC9 | Future users dialog |
| 400 | 0x190 | User state changed notification |
| 500 | 0x1F4 | Block/ignore failure notification |
| 510 | 0x1FE | Block/ignore list update |

### Voice Groups (Chat Rooms)

| Opcode | Hex | Description |
|--------|-----|-------------|
| 310 | 0x136 | Voice group join request |
| 312 | 0x138 | Voice group user info update |
| 315 | 0x13B | Voice group socket/connection info |
| 320 | 0x140 | Voice group user left/departed |
| 330 | 0x14A | Group list update |
| 331 | 0x14B | Group member count update |
| 332 | 0x14C | Category/subcategory list update |
| 333 | 0x14D | Language/subcategory list |
| 334 | 0x14E | Affiliate subcategory list |
| 340 | 0x154 | Voice group user join |
| 350 | 0x15E | Voice group text message |
| 351 | 0x15F | Voice group admin broadcast message |
| 355 | 0x163 | Voice group mic/speaking status |
| 360 | 0x168 | Voice group invite |
| 370 | 0x172 | Voice group admin promotion |
| 372 | 0x174 | Voice group hand raised status |
| 380 | 0x17C | Voice group kick/bounce notification |
| 381 | 0x17D | Voice group "red dot" - mic revoked |
| 396 | 0x18C | Voice group video/webcam status |
| 397 | 0x18D | Voice group "un-red-dot" - mic granted |
| 399 | 0x18F | Voice group "on hold" cleared |
| 415 | 0x19F | Parental controls reset |
| 420 | 0x1A4 | Group name update |
| 690 | 0x2B2 | Capacity/limit setting |
| 900 | 0x384 | Admin/moderator permissions |

### P2P Connections (File Transfer, Video, Voice)

| Opcode | Hex | Description |
|--------|-----|-------------|
| 443 | 0x1BB | File transfer hangup |
| 444 | 0x1BC | File transfer connection info |
| 445 | 0x1BD | P2P connection info (ip=, port=) |
| 449 | 0x1C1 | P2P connection info (host:port format) |
| 450 | 0x1C2 | P2P connection info (extended) |
| 451 | 0x1C3 | P2P hangup/disconnect |
| 700 | 0x2BC | Video P2P connection info |
| 701 | 0x2BD | Video refusal/decline |
| 720 | 0x2D0 | Video hangup/disconnect |
| 6100 | 0x17D4 | User P2P connection setup |
| 6110 | 0x17DE | User P2P connection management |
| 6120 | 0x17E8 | Extended P2P connection info |
| 6130 | 0x17F2 | P2P connection confirmation |

### Server Push & Embedded Content

| Opcode | Hex | Description |
|--------|-----|-------------|
| 800 | 0x320 | Push URL to group browser |
| 810 | 0x32A | Push URL to user browser |
| 2200 | 0x898 | Display notification dialog |

### Administrative / Remote Control

> **Note**: These opcodes demonstrate that the Paltalk server had significant control over client machines in this era. This was common in early 2000s software before modern security practices were established.

| Opcode | Hex | Description |
|--------|-----|-------------|
| 42 | 0x2A | **Remote terminate** - forcefully shuts down the client |
| 2104 | 0x838 | **Remote registry write** - creates/sets registry values |
| 2105 | 0x839 | **Remote registry delete** - deletes registry values |
| 2122 | 0x84A | **System info request** - gathers process/system info |

---

## Opcode Details

### Opcode -79 / 1140 (0x474) - Authentication Challenge

Both opcodes `-79` (0xFFB1) and `1140` (0x474) trigger the same authentication handler.

**Purpose**: Server sends a challenge, client responds with encrypted password.

**Flow**:
1. Server sends challenge data to client
2. Client extracts first 3 bytes, converts to integer, subtracts 509 to get the SERVER_KEY
3. Client encrypts the stored password using the GINGER_KEY algorithm (see Password Encryption section)
4. Client responds with opcode `0xFB84` containing the encrypted password

**Response opcode**: `0xFB84` (-1148 decimal)

---

### Opcode 20 (0x14) - Instant Message Received

Receives an instant message from another user.

**Payload structure**:

| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Sender UID |
| 4 | N | string (null-terminated) | Message text |

**Example payload** (hex):
```
00 00 03 E8   48 65 6C 6C 6F 00
└─────┬────┘  └───────┬────────┘
 UID=1000      "Hello\0"
```

---

### Opcode 26 (0x1A) - PalProfiles Message

Receives a PalProfiles instant message (different from regular IM).

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Sender UID (converted via `ntohl`) |
| 4 | 4 | uint32 (big-endian) | Sender ID (converted via `ntohl`) |
| 8 | 4 | uint32 (big-endian) | Receiver UID (converted via `ntohl`) |
| 12 | 4 | uint32 (big-endian) | Unknown field (converted via `ntohl`) |
| 16 | N | string (null-terminated) | Message text |

**Parsing flow**:
1. Read 4 bytes as sender UID (big-endian)
2. Read 4 bytes as sender ID (big-endian)
3. Read 4 bytes as receiver UID (big-endian)
4. Read 4 bytes as unknown field (big-endian)
5. Allocate buffer of size `payload_size - 15`
6. Read remaining `payload_size - 16` bytes as message text
7. Null-terminate the message

**Error messages**:
- "Bad read on sender uid"
- "Bad read on sender id"
- "Bad read on receiver uid"
- "Trouble receiving PalProfiles message!"

**Behavior**:
- Looks up user by negated sender UID (`-sender_uid`)
- If user not found, plays notification sound (ID `0x18B`) and shows window
- Logs with prefix character `'P'` (0x50) to distinguish from regular IMs

**Example payload** (hex):
```
00 00 03 E8   00 00 00 01   00 00 07 D0   00 00 00 00   48 69 00
└─────┬────┘  └─────┬────┘  └─────┬────┘  └─────┬────┘  └──┬───┘
Sender UID    Sender ID     Receiver UID   Unknown       "Hi\0"
   =1000         =1            =2000          =0
```

---

### Opcode -67 (0xFFBD) / 67 (0x43) - Buddy List Update



**Purpose**: Updates the buddy list with online/offline user status.

**Delimiter**: `0xC8` (200 decimal)

**Payload format**: Delimited string containing user entries separated by `0xC8`.

**Payload structure**:
```
<user_entry_1>È<user_entry_2>È<user_entry_3>...
```
Where `È` is the delimiter byte (0xC8).

**Parsing flow**:
1. Allocate buffer of size `payload_size + 1`
2. Read entire payload as string
3. Split string by delimiter `0xC8` using `strtok`
4. For each entry, process user data
5. Each entry is parsed to extract user info

**Entry processing** ():
- Parses user string to create/update user record
- Sets online flag at offset `0x28C` to 1
- Checks if user already exists
- Updates UI

**Example payload** (hex):
```
75 73 65 72 31 C8 75 73 65 72 32 C8 75 73 65 72 33
└─────┬──────┘    └─────┬──────┘    └─────┬──────┘
   "user1"          "user2"          "user3"
```

---

### Opcode -65 (0xFFBF) / 68-69 (0x44-0x45) - Search Results

**Handlers**:
-  (primary)
-  (alternate)

**Purpose**: Returns user search/profile results.

**Delimiter**: `\n` (newline, 0x0A)

**Payload format**: Key-value pairs separated by newlines.

**Payload fields**:
| Field | Description |
|-------|-------------|
| `first=` | First name |
| `last=` | Last name |
| `nickname=` | User nickname |
| `email=` | Email address |
| `get_offers_from_affiliates=` | Marketing opt-in (Y/N) |
| `sex=` | Gender (single char) |
| `age=` | Age (integer) |
| `street=` | Street address |
| `zip=` | ZIP/postal code |
| `country=` | Country |
| `income=` | Income level (integer) |
| `home=` | Home phone |

**Parsing flow**:
1. Allocate buffer of size `payload_size + 1`
2. Read entire payload as string
3. Split by newline delimiter using `strtok`
4. For each line, use `strstr` to find field prefix
5. Extract value after `=` sign
6. If value is "null", treat as empty string

**Error messages**:
- "could not receive search results"

**Example payload**:
```
first=John
last=Doe
nickname=johndoe
email=john@example.com
sex=M
age=25
country=USA
```

---

### Opcode 120 (0x78) - Server Notification Message



**Purpose**: Server notification message to display to the user.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 2 | uint16 (big-endian) | Message type (converted via `ntohs`) |
| 2 | N | string (null-terminated) | Message text to display |

**Parsing flow**:
1. Read 2 bytes as message type (big-endian, convert with `ntohs`)
2. Read remaining `payload_size - 2` bytes as message text
3. Null-terminate the message

**Behavior**:
- If message type == 2:
  - Displays MessageBox with the message text (uType `0x40024` = MB_YESNO | MB_ICONQUESTION | MB_TOPMOST)
  - If user clicks "Yes" (return 6), opens a dialog (template `0x12F`)
  - Then sends `WM_CLOSE` (0x10) to main window
- If message type != 2: returns success without display

**Error messages**:
- "Paltalk Offline" (on read failure)

**Example payload** (hex):
```
00 02   53 65 72 76 65 72 20 6D 65 73 73 61 67 65 00
└──┬─┘  └──────────────────┬──────────────────────┘
type=2         "Server message\0"
```

---

### Opcode 200 (0xC8) - Future User Status



**Purpose**: Updates status information for users (likely for "future" or pending contacts).

**Delimiter**: `0xC8` (200 decimal)

**Payload format**: Delimited entries, each containing key-value pairs.

**Entry fields**:
| Field | Description |
|-------|-------------|
| `email=` | User email address |
| `status=` | Status value (integer, parsed via `atoi`) |

**Parsing flow**:
1. Allocate buffer of size `payload_size + 1`
2. Read entire payload as string
3. Null-terminate the string
4. Split by delimiter `0xC8` using `strtok`
5. For each entry, process:
   - Find `email=` field via `strstr`
   - Find `status=` field via `strstr`
   - Parse status as integer
   - Extract email value (6 chars after `email=`)

**Error messages**:
- "could not receive future user status"

**Example payload**:
```
email=user@example.comÈstatus=1Èemail=other@example.comÈstatus=0
```
Where `È` is the delimiter byte (0xC8).

---

### Opcode 201 (0xC9) - Future Users Dialog



**Purpose**: Shows or creates the "Future Users Messages" dialog window.

**Payload**: **Must be zero length** (empty payload).

**Behavior**:
1. Checks if payload length is 0
2. If non-zero: logs error "Future Users Messages with nonzero length" and returns failure
3. If dialog window handle (a global) doesn't exist:
   - Creates dialog using `CreateDialogParamA` with template `0x182` (386)
   - Dialog procedure: 
   - Stores handle in a global
4. If dialog already exists:
   - Calls `ShowWindow` with `SW_SHOWNORMAL` (1) to bring it to foreground

**Dialog template**: Resource ID `0x182` (386 decimal)

**Error messages**:
- "Future Users Messages with nonzero length"

**Example packet**:
```
Header: 00 C9 00 00 00 00 (opcode 201, payload size 0)
Payload: (empty)
```

**Notes**:
- This opcode is a simple trigger with no data
- It manages a singleton dialog window (creates if not exists, shows if exists)
- Related to opcode 200 which provides the actual future user status data

---

### Opcode 310 (0x136) - Voice/Audio Group Join



**Purpose**: Server sends voice group connection details for joining an audio chat room.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Host IP address (network byte order) |
| 4 | 2 | uint16 (big-endian) | Port number |
| 6 | 2 | uint16 (big-endian) | Flags/buffer field |
| 8 | 2 | uint16 (big-endian) | Unknown field |
| 10 | 2 | uint16 (big-endian) | Unknown field |
| 12 | 2 | uint16 (big-endian) | Group ID (compared against a global) |
| 14 | 2 | uint16 (big-endian) | Unknown field |
| 16 | 2 | uint16 (big-endian) | Unknown field |
| 18 | 2 | uint16 (big-endian) | Unknown field |
| 20 | 2 | uint16 (big-endian) | Unknown field |
| 22 | N | string | Connection data/nickname (payload_size - 22 bytes) |

**Parsing flow**:
1. Read 4 bytes as host IP (big-endian, convert with `ntohl`)
2. Read 2 bytes as port (big-endian, convert with `ntohs`)
3. Read 2 bytes as buffer flags
4. Read 2 bytes (unknown)
5. Read 2 bytes (unknown)
6. Read 2 bytes as group ID
7. Read 2 bytes (unknown)
8. Read 2 bytes (unknown)
9. Read 2 bytes (unknown)
10. Read 2 bytes (unknown)
11. Read remaining `payload_size - 22` bytes as string data
12. Null-terminate the string

**Group rating** (first byte of string):
- `'A'` (0x41): Adult rating - triggers age verification if age check fails (code 4)
- `'R'` (0x52): R-rated - triggers age verification if age check fails (code 5)
- `'G'` (0x47): General rating - triggers age verification if age check fails (code 6)
- Default: Proceeds to voice group setup

**Voice group setup**:
- Checks if user is already in a voice group (shows confirmation dialog)
- Checks audio/bandwidth settings via `flt_4E44EC` (value 3.0 or 6.0)
- Creates voice connection dialog (template `0xC23`)
- Calls  with all parsed parameters

**Error messages**:
- "Paltalk Offline" (multiple read failures)

**Example payload** (hex):
```
C0 A8 01 64   1F 90   00 01   00 00   00 00   00 06
└─────┬─────┘ └──┬─┘  └──┬─┘  └──┬─┘  └──┬─┘  └──┬─┘
IP=192.168.1.100 port   flags   unk     unk    group_id
                8080                            =6

00 00   00 00   00 00   00 00   52 6F 6F 6D 31 00
└──┬─┘  └──┬─┘  └──┬─┘  └──┬─┘  └───────┬───────┘
 unk     unk     unk     unk      "Room1\0"
```

---

### Opcode 312 (0x138) - Voice Group User Info



**Purpose**: Updates user information within a voice group (audio chat room).

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | User ID (converted via `ntohl`) |
| 4 | 4 | uint32 (big-endian) | Unknown field (converted via `ntohl`) |
| 8 | 2 | uint16 (big-endian) | Flag/status field (converted via `ntohs`) |

**Parsing flow**:
1. Read 4 bytes as user ID (big-endian, convert with `ntohl`)
2. Read 4 bytes as unknown field (big-endian, convert with `ntohl`)
3. Read 2 bytes as flag/status (big-endian, convert with `ntohs`)
4. Call  with (user_id, unknown_field, flag)

**Processing** ():
- Looks up user by ID
- If flag is 0
- Calls  to get additional user info
- Sets user status field at offset `0x238` based on flag value
- Updates voice group UI if conditions are met

**Error messages**:
- "Paltalk Offline" (multiple read failures)

**Example payload** (hex):
```
00 00 03 E8   00 00 00 01   00 01
└─────┬────┘  └─────┬────┘  └──┬─┘
  user_id      unknown       flag
   =1000         =1           =1
```

---

### Opcode 315 (0x13B) - Voice Group Socket Info



**Purpose**: Provides socket/connection information for a voice group, setting up network endpoints.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | User ID (converted via `ntohl`) |
| 4 | 4 | uint32 (big-endian) | Source address (copied to sockaddr) |
| 8 | 4 | uint32 (big-endian) | Port 1 (lower 16 bits used as port) |
| 12 | 4 | uint32 (big-endian) | Port 2 (lower 16 bits used as port) |

**Parsing flow**:
1. Read 4 bytes as user ID (big-endian, convert with `ntohl`)
2. Call  with user ID
3. Read 4 bytes as source address (stored in sockaddr structure)
4. Read 4 bytes, convert with `ntohl`, extract lower 16 bits as port 1
5. Convert port 1 with `ntohs` for sockaddr
6. Read 4 bytes, convert with `ntohl`, extract lower 16 bits as port 2
7. Copy source to secondary sockaddr structure
8. Convert port 2 with `ntohs` for secondary sockaddr
9. Call  with user ID and both sockaddr structures

**Sockaddr setup**:
- Creates two sockaddr_in structures with `sin_family = 2` (AF_INET)
- First sockaddr uses port 1
- Second sockaddr uses port 2
- Both share the same source address

**Processing** ():
- Copies source to global buffer at `unk_4FF314`
- Sets global flags a global and a global to 1
- Sets a global to `0x91` (145)
- Calls  with first sockaddr
- If a global is non-zero

**Error messages**:
- "Paltalk Offline" (multiple read failures)

**Example payload** (hex):
```
00 00 03 E8   C0 A8 01 64   00 00 1F 90   00 00 1F 91
└─────┬────┘  └─────┬─────┘ └─────┬─────┘ └─────┬─────┘
  user_id      src_addr       port1=8080    port2=8081
   =1000     192.168.1.100
```

---

### Opcode 320 (0x140) - Voice Group User Left



**Purpose**: Notifies that a user has left/departed from a voice group.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | User ID (converted via `ntohl`) |
| 4 | 4 | uint32 (big-endian) | Secondary ID (converted via `ntohl`) |

**Parsing flow**:
1. Read 4 bytes as user ID (big-endian, convert with `ntohl`)
2. Read 4 bytes as secondary ID (big-endian, convert with `ntohl`)
3. Look up user with user ID
4. If user found, initiate the operation
5. If entry found, initiate the operation

**Processing** ():
- Looks up user
- Calls  with user data (character 'L' = 0x4C for "left")
- Updates multiple UI dialog items via `SendMessageA` with message `0x14C`
- Removes user from list view controls (message `0x144`)
- Updates 6 different dialog windows (multiple dialog windows)

**Error messages**:
- "Paltalk Offline" (multiple read failures)

**Example payload** (hex):
```
00 00 03 E8   00 00 00 01
└─────┬────┘  └─────┬────┘
  user_id     secondary_id
   =1000          =1
```

---

### Opcode 330 (0x14A) - Group List Update



**Purpose**: Updates the group/room list with group information. Each group entry is sent in key=value format with newline-separated fields.

**Payload structure**:

The outer payload uses delimiter `0xC8` (200) to separate multiple group entries. Each entry is parsed by  which uses `\n` (newline) to separate key=value pairs.

**Fields** (newline-separated, each as `key=value`):
| Key | Type | Description |
|-----|------|-------------|
| `group_id` | integer | Unique group/room identifier |
| `num_members` | integer | Current number of members in the group |
| `name` | string | Display name of the group |
| `rating` | char | Content rating: 'A' = Adult, 'R' = R-rated, 'G' = General |
| `catg` | integer | Category ID (see  for category lookup) |
| `type` | integer | Group type identifier |
| `lock` | char | Lock status: 'Y' = locked/password protected |
| `c` | integer | Unknown count (possibly capacity or connection count) |

**Parsing flow**:
1. Clear/reset list via `SendMessageA` with message `0x110A` to dialog item `0x44E`
2. If item exists, process clear itor set it
3. Allocate buffer (payload size + 1 bytes)
4. Copy payload to buffer
5. Parse outer payload with delimiter `0xC8` into array (up to 800 entries)
6. For each entry, call :
   - Parse entry with `\n` delimiter into key=value array
   - For each key=value, split on `=` and match key name
   - Perform age verification for Adult ('A') and R-rated ('R') content
   - Format display string as `"%s (%d)"` (name with member count)
   - Add item to ListView control via `SendMessageA` with message `0x1100` (LVM_INSERTITEMA)

**Age verification** ():
- Rating 'A' (Adult): calls with parameter 4
- Rating 'R' (R-rated): calls with parameter 5
- Rating 'G' (General): calls with parameter 6
- If verification fails, group is not displayed

**Display format**:
- Groups shown as: `"GroupName (123)"` where 123 is the member count
- Rating displayed as "Adult" or "General" text

**Error messages**:
- String ID `0x253` (595): Read failure / incomplete payload (calls )

**Example payload** (hex with ASCII):
```
67 72 6F 75 70 5F 69 64 3D 31 32 33 34 0A 6E 61   group_id=1234.na
6D 65 3D 54 65 73 74 20 52 6F 6F 6D 0A 6E 75 6D   me=Test Room.num
5F 6D 65 6D 62 65 72 73 3D 35 30 0A 72 61 74 69   _members=50.rati
6E 67 3D 47 0A 63 61 74 67 3D 31 0A 74 79 70 65   ng=G.catg=1.type
3D 30 0A 6C 6F 63 6B 3D 4E 0A 63 3D 31 30 30      =0.lock=N.c=100
```

**Decoded example**:
```
group_id=1234
name=Test Room
num_members=50
rating=G
catg=1
type=0
lock=N
c=100
```

**Multiple groups**: Separated by `0xC8` byte:
```
group_id=1234\nname=Room 1\n...<0xC8>group_id=5678\nname=Room 2\n...
```

---

### Opcode 331 (0x14B) - Group Member Count Update



**Purpose**: Updates the member count for groups in the group list. Refreshes the UI column that shows number of users per group.

**Payload structure**:

Outer delimiter `0xC8` (200) separates multiple group entries. Each entry uses `\n` (newline) to separate key=value pairs.

**Fields** (newline-separated, each as `key=value`):
| Key | Type | Description |
|-----|------|-------------|
| `id=` | integer | Group ID to update |
| `#=` | integer | New member count for the group |

**Parsing flow**:
1. Load string resource ID `0x251` (593) - likely column header text
2. Send message `0x101A` (LVM_SETCOLUMNWIDTH) to dialog item `0x44E` with width 4
3. Reset global to 0
4. Allocate buffer (0xFA0 = 4000 bytes max for entry array)
5. Parse outer payload with delimiter `0xC8` into array (up to 1000 entries)
6. For each entry, call :
   - Parse with `\n` delimiter
   - Find `id=` field, extract group ID (atoi after 3 chars)
   - Find `#=` field, extract member count (atoi after 2 chars)
   - Look up group in global array a global (stride 0x10C = 268 bytes)
   - Update member count at offset `0x104` (260) in group structure
7. Call  to refresh UI

**Group structure** (at a global):
- Offset 0x00: Group ID (initialized to `0xFFFFE5F6` = -6666 when empty)
- Offset 0x104: Member count

**Error messages**:
- "Paltalk Offline" (read failure)

**Example payload**:
```
id=1234
#=50<0xC8>id=5678
#=25
```

**Decoded example**:
```
Entry 1: Group 1234 has 50 members
Entry 2: Group 5678 has 25 members
```

**Multiple entries**: Separated by `0xC8` byte:
```
id=1234\n#=50<0xC8>id=5678\n#=25
```

**Notes**:
- This is a lightweight update that only changes the member count display
- Related to opcode 330 which provides full group information
- The `#=` field is an unusual field name (single character with equals)

---

### Opcode 332 (0x14C) - Category/Subcategory List Update



**Purpose**: Updates the category tree view with category and subcategory entries. Categories can be expanded/collapsed and contain groups underneath them.

**Payload structure**:

Outer delimiter `0xC8` (200) separates multiple entries. Each entry uses `\n` (newline) to separate key=value pairs.

**Special case**: If an entry contains `catg=` at the start, it sets the current category ID (a global) and returns immediately. Otherwise, processes as a full category/subcategory entry.

**Fields** (newline-separated, each as `key=value`):
| Key | Type | Description |
|-----|------|-------------|
| `catg=` | integer | Category ID (special: sets global and returns early) |
| `id` | integer | Unique category/subcategory identifier |
| `#` | integer | Member count for this category |
| `nm` | string | Category display name |
| `r` | char | Content rating: 'A' = Adult, 'R' = R-rated, 'G' = General |
| `p` | integer | Parent category ID (0 = top-level) |
| `v` | integer | Visibility/expand state: 0=expanded, 1=collapsed, 2=leaf |
| `l` | char | Lock status: '1' = locked |
| `c` | string | Color as 9-digit RGB (e.g., "255128064" = RGB(255,128,64)) |

**Color parsing** (`c` field):
- Characters 0-2: Red component (atoi, mask to 8 bits)
- Characters 3-5: Green component (atoi, shifted << 8)
- Characters 6-8: Blue component (atoi, shifted << 16)
- Combined: `(blue << 16) | (green << 8) | red`

**Visibility/image indices**:
- `v=0` (expanded): Image index 5
- `v=1` (collapsed): Image index 3
- `v=2` (leaf): Image index 4

**Rating image indices**:
- 'A' (Adult): Image index 4
- 'R' (R-rated): Image index 9
- 'G' (General): Image index 7

**Parsing flow**:
1. Set global to 1 (enable sorting mode)
2. Allocate buffer (0xC80 = 3200 bytes max for entry array)
3. Parse outer payload with delimiter `0xC8` into array
4. For each entry, call :
   - Check for `catg=` prefix (category mode) - if found, set global and return
   - Parse with `\n` delimiter into key=value array
   - Extract all fields (id, #, nm, r, p, v, l, c)
   - Perform age verification for Adult/R-rated content
   - Search for existing item with `LVM_FINDITEM` (0x100D)
   - Insert new item with `LVM_INSERTITEM` (0x1007) if not found
   - Set sub-items with `LVM_SETITEM` (0x1006) for columns
5. Sort ListView with `LVM_SORTITEMS` (0x1030)
6. Scroll to top with `LVM_SCROLL` (0x1014) value -10000

**ListView columns** (via `LVM_SETITEM`):
- Column 0: Icon based on visibility and rating
- Column 1: Icon based on lock status (5=unlocked, 3=locked)
- Column 2: Category name
- Column 3: Color indicator

**lParam encoding** (packed into 32-bit value):
- Bits 0: Parent flag (`p & 1`)
- Bits 1-2: Visibility state (`v & 3`) << 1
- Bit 3: Lock flag (`l == '1'`) << 3
- Bits 4-5: Rating code (A=0, R=1, G=2) << 4
- Bits 6-15: Member count (`# & 0x3FF`) << 6
- Bits 16-31: Category ID (`id & 0xFFFF`) << 16

**Error messages**:
- String ID `0x253` (595): Read failure / incomplete payload

**Example payload**:
```
catg=5<0xC8>id=100
nm=Music
r=G
p=0
v=0
#=50
l=0
c=000128255
```

**Decoded example**:
```
Entry 1: Set current category to 5
Entry 2: Category ID 100, "Music", General rating, top-level (p=0),
         expanded (v=0), 50 members, unlocked, blue color (RGB 0,128,255)
```

**Notes**:
- This builds the hierarchical category tree for browsing groups
- Related to opcode 330 (groups within categories) and 331 (member counts)
- The `catg=` shorthand entry is used to select which category to populate
- Age verification prevents Adult/R-rated categories from displaying if user fails check

---

### Opcode 333 (0x14D) - Language/Subcategory List (Mode 2)



**Purpose**: Updates a secondary category/language list. This appears to be for language-specific or regional subcategories within the main category tree.

**Payload structure**:

Outer delimiter `0xC8` (200) separates multiple entries. Each entry uses `\n` (newline) to separate key=value pairs.

**Fields** (newline-separated, each as `key=value`):
| Key | Type | Description |
|-----|------|-------------|
| `id` | integer | Unique identifier for the subcategory |
| `nm` | string | Display name (up to 256 chars) |
| `#` | integer | Member/group count in this subcategory |

**Data structure** (at a global, stride 0x108 = 264 bytes):
- Offset 0x00 (4 bytes): ID (initialized to `0xFFFFE5F6` = -6666 when empty)
- Offset 0x04 (256 bytes): Name string
- Offset 0x104 (4 bytes): Member count

**Parsing flow**:
1. Initialize array at a global (512 entries, stride 0x108) - set all IDs to -6666
2. Load string resource ID `0x17C1` (6081) - likely column header
3. Send `LVM_SETCOLUMNWIDTH` (0x101A) to dialog item `0x44E` with width 4
4. Set global to 2 (language/subcategory mode)
5. Allocate buffer (0xC80 = 3200 bytes max for entry array)
6. Parse outer payload with delimiter `0xC8` into array
7. For each entry, call :
   - Parse with `\n` delimiter into key=value array
   - Extract `id`, `nm`, `#` fields
   - Find first empty slot in array (ID == -6666)
   - Store ID at offset 0x00
   - Copy name to offset 0x04
   - Store member count at offset 0x104
   - Search for existing item with `LVM_FINDITEM` (0x100D)
   - Insert new item with `LVM_INSERTITEM` (0x1007) if not found
   - Set sub-items with `LVM_SETITEM` (0x1006) for columns
8. Sort ListView with `LVM_SORTITEMS` (0x1030)
9. Scroll to top with `LVM_SCROLL` (0x1014) value -10000

**lParam encoding** (packed into 32-bit value):
- Bits 6-15: Member count (`# & 0x3FF`) << 6
- Bits 16-31: Subcategory ID (`id & 0xFFFF`) << 16

**ListView columns** (via `LVM_SETITEM`):
- Column 0: Icon (image index 6)
- Column 1: Icon (image index 8)
- Column 2: Icon (image index 8)
- Column 3: Name text

**Error messages**:
- "Paltalk Offline" (read failure)

**Example payload**:
```
id=10
nm=English
#=500<0xC8>id=20
nm=Spanish
#=250
```

**Decoded example**:
```
Entry 1: ID 10, "English", 500 members
Entry 2: ID 20, "Spanish", 250 members
```

**Notes**:
- Sets a global to 2, distinguishing from opcode 331 (mode 0) and 332 (mode 1)
- Simpler than opcode 332 - no rating, color, or visibility fields
- Maximum 512 entries in the internal array
- Related to opcodes 330-332 for the complete category/group browsing system

---

### Opcode 334 (0x14E) - Affiliate Subcategory List (Mode 3)

 → 

**Purpose**: Updates an affiliate/partner subcategory list. This appears to be for third-party affiliates like TiVeJo and similar partner services within the main category tree.

**Payload structure**:

Outer delimiter `0xC8` (200) separates multiple entries. Each entry uses `\n` (newline) to separate key=value pairs.

**Special shorthand field**:
| Key | Type | Description |
|-----|------|-------------|
| `aff=` | integer | Sets affiliate ID in global, returns early |

If payload starts with `aff=`, it sets the current affiliate context and returns without processing further. Otherwise, payload contains category entries:

**Fields** (newline-separated, each as `key=value`):
| Key | Type | Description |
|-----|------|-------------|
| `id` | integer | Unique identifier for the subcategory |
| `#` | integer | Member/group count in this subcategory |
| `nm` | string | Display name (up to 256 chars) |
| `r` | char | Rating: `A` (Adult), `R` (R-rated), `G` (General) |
| `p` | integer | Parent ID (for hierarchy, bit 0 used in lParam) |
| `v` | integer | Visibility: `0`=expanded (icon 5), `1`=collapsed (icon 3), `2`=leaf (icon 4) |
| `l` | char | Lock status: `1`=locked, else unlocked |

**lParam encoding** (packed into 32-bit value):
```
Bits 0:     Parent ID & 1 (hierarchy indicator)
Bits 1-2:   Visibility value (v & 3) << 1
Bit 3:      Lock status (1 if l='1') << 3
Bits 4-5:   Rating: A=0x00, R=0x10, G=0x20
Bits 6-15:  Member count (# & 0x3FF) << 6
Bits 16-31: Category ID (id & 0xFFFF) << 16
```

**Age verification**:
- Rating `A` (0x41): Calls  - Adult content verification
- Rating `R` (0x52): Calls  - R-rated content verification
- Rating `G` (0x47): Calls  - General (always allowed)

If verification fails, the entry is skipped (returns 0).

**Adult filter check** (a global):
- If adult filter is OFF (a global == 0) and rating is `A` or `R`, entry is skipped

**Parsing flow**:
1. Check for `aff=` shorthand - if found, set a global and return
2. Set global to 3 (affiliate subcategory mode)
3. Allocate buffer (0xC80 = 3200 bytes max for entry array)
4. Parse outer payload with delimiter `0xC8` into array
5. For each entry, call :
   - Parse with `\n` delimiter into key=value array
   - Extract `id`, `#`, `nm`, `r`, `p`, `v`, `l` fields
   - Check age verification based on rating
   - Check adult filter setting
   - Search for existing item with `LVM_FINDITEM` (0x100D) using lParam
   - If found (not -1), skip duplicate
   - Insert new item with `LVM_INSERTITEM` (0x1007)
   - Set icon based on visibility value:
     - v=0: Icon 5 (expanded folder)
     - v=1: Icon 2 (collapsed) for subitem, Icon 5 for main
     - v=2: Icon 1 (leaf item)
   - Set lock icon (column 2): Icon 5 (unlocked) or Icon 3 (locked)
   - Set name text (column 3)
   - Set member count text (column 4)
   - Set ID text (column 5)
6. Sort ListView with `LVM_SORTITEMS` (0x1030)
7. Scroll to top with `LVM_SCROLL` (0x1014) value -10000

**ListView columns** (via `LVM_SETITEM`):
- Column 0: Main icon (based on visibility)
- Column 1: Rating icon: A=4, R=9, G=7
- Column 2: Lock icon (5=unlocked, 3=locked)
- Column 3: Name text
- Column 4: Member count as decimal string
- Column 5: Category ID as decimal string

**Error messages**:
- "Paltalk Offline" (read failure)

**Example payload** (affiliate context):
```
aff=5
```
This sets the current affiliate to ID 5 (e.g., TiVeJo).

**Example payload** (category entries):
```
id=100
nm=TiVeJo Brasil
#=1500
r=G
p=0
v=0
l=0<0xC8>id=101
nm=TiVeJo Chat
#=200
r=G
p=100
v=2
l=0
```

**Decoded example**:
```
Entry 1: ID 100, "TiVeJo Brasil", 1500 members, General, root node, expanded, unlocked
Entry 2: ID 101, "TiVeJo Chat", 200 members, General, parent=100, leaf node, unlocked
```

**Notes**:
- Sets a global to 3, distinguishing from:
  - Opcode 331 (mode 0 - group member count)
  - Opcode 332 (mode 1 - main categories)
  - Opcode 333 (mode 2 - language subcategories)
- Similar to opcode 332 but for affiliate/partner content
- The `aff=` shorthand sets which affiliate's content will be displayed
- Has all the same fields as opcode 332 except lacks the `c=` color field
- Part of the category/group browsing system with opcodes 330-333
- Affiliates like TiVeJo were partner services integrated into Paltalk

---

### Opcode 340 (0x154) - Voice Group User Join/Info Update

 → 

**Purpose**: Updates user information when a user joins or changes status in a voice group (audio chat room). Contains detailed user profile information including name, nickname, display name, permissions, and color.

**Payload structure**:

Outer delimiter `0xC8` (200) separates multiple user entries. Each entry uses `\n` (newline) to separate key=value pairs.

**Fields** (newline-separated, each as `key=value`):
| Key | Type | Description |
|-----|------|-------------|
| `group_id` | integer | Voice group identifier |
| `uid` | integer | User's unique identifier |
| `first` | string | User's first name (up to 128 chars) |
| `last` | string | User's last name (up to 128 chars) |
| `nickname` | string | User's nickname (up to 128 chars) |
| `display` | string | User's display name (up to 128 chars) |
| `admin` | integer | Admin level (0 = regular user, higher = more privileges) |
| `host` | integer | Host status (non-zero = is host, converted to boolean) |
| `req` | integer | Request/permission flags |
| `mic` | integer | Microphone permission status |
| `pub` | char | Public status: `Y` = public, else private |
| `color` | string | User's name color as 9-digit RGB (e.g., "255128064") |

**Color parsing** (`color` field):
- Characters 0-2: Red component (atoi, mask to 8 bits)
- Characters 3-5: Green component (atoi, shifted << 8)
- Characters 6-8: Blue component (atoi, shifted << 16)
- Combined: `(blue << 16) | (green << 8) | red`
- If any component is out of range (0-255), color is set to 0

**Parsing flow**:
1. Allocate buffer (0xFA0 = 4000 bytes max for entry array)
2. Parse outer payload with delimiter `0xC8` into array
3. For each entry, call :
   - Parse with `\n` delimiter into key=value array
   - Extract all fields (group_id, uid, first, last, nickname, display, admin, host, req, mic, pub, color)
   - Call  with (group_id, uid) to find existing user
   - If user not found:
     - Call  to create user structure with all parsed fields
     - Call  to initialize user
     - Call  to add user to voice group
4. After processing all entries, if `host` was non-zero:
   - Call  to mark user as host
5. Store last group_id in `var_FB8`
6. If group_id > 0:
   - Look up user
   - Set field at offset `0x144` to 1 (marks user as present)
7. Send message `0x1115` to dialog item `0x44E` to update UI

**User structure creation** ( parameters):
1. first name (char*)
2. last name (char*)
3. nickname (char*)
4. display name (char*)
5. admin level (int)
6. uid (int)
7. group_id (int)
8. host status (int)
9. req flags (int)
10. mic status (int)
11. color (int)
12. pub status (int)

**Error messages**:
- String ID `0x1AD` (429): "OhOh!" - Read failure / incomplete payload (displays MessageBox)

**Example payload**:
```
group_id=1234
uid=5678
first=John
last=Doe
nickname=johndoe
display=JohnnyD
admin=0
host=0
req=0
mic=1
pub=Y
color=255000000<0xC8>group_id=1234
uid=9999
first=Jane
last=Smith
nickname=jsmith
display=Admin Jane
admin=1
host=1
req=0
mic=1
pub=Y
color=000255000
```

**Decoded example**:
```
Entry 1: User 5678 "JohnnyD" in group 1234, regular user, has mic, public, red color
Entry 2: User 9999 "Admin Jane" in group 1234, admin, is host, has mic, public, green color
```

**Notes**:
- This opcode is related to opcode 310 (voice group join) and 312 (voice group user info)
- Provides comprehensive user profile information for voice chat participants
- Color is displayed as the user's name color in the chat room
- The `host` field indicates if user is the room owner/creator
- The `admin` field indicates moderation privileges
- Related to opcode 320 (user left) for the complete voice group lifecycle

---

### Opcode 350 (0x15E) - Voice Group Text Message



**Purpose**: Receives a text chat message within a voice group (audio chat room). This is for text communication in voice rooms, separate from private IMs (opcode 20).

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Group ID (converted via `htonl`) |
| 4 | 4 | uint32 (big-endian) | Sender user ID (converted via `htonl`) |
| 8 | N | string (null-terminated) | Message text |

**Parsing flow**:
1. Read 4 bytes as group ID (big-endian, convert with `htonl`)
2. Read 4 bytes as sender user ID (big-endian, convert with `htonl`)
3. Allocate buffer of size `payload_size - 7`
4. Read remaining `payload_size - 8` bytes as message text
5. Null-terminate the message
6. Call  with (message, group_id, sender_id, "RECEIVED: ", 'R')
7. Look up sender with group_id

**Message display**:
- If user exists and their field at offset `0x130` is non-zero:
  - If message was successfully processed, play notification sound (ID `0x179`)
- Appends message to text control (dialog item `0x47B`)
- If text length exceeds 0x7D00 (32000) chars:
  - Uses `EM_LINEFROMCHAR` (0xC9) to find line at position 0x7530 (30000)
  - Uses `EM_LINEINDEX` (0xBB) to get character position
  - Uses `EM_SETSEL` (0xB1) to select from start to that position
  - Uses `EM_REPLACESEL` (0xC2) to delete old text (replacement from `unk_4E45B4`)

**Text control management**:
- Dialog item ID: `0x47B` (1147 decimal)
- Auto-scroll behavior if user field at offset `0x54C` is non-zero

**Error messages**:
- "Paltalk Offline" (multiple read failures)

**Example payload** (hex):
```
00 00 04 D2   00 00 13 88   48 65 6C 6C 6F 20 77 6F 72 6C 64 00
└─────┬─────┘ └─────┬─────┘ └────────────┬────────────────────┘
group_id=1234  sender=5000         "Hello world\0"
```

**Notes**:
- This is for room chat, distinct from opcode 20 (private IM)
- Text is logged with prefix "RECEIVED: " and character 'R' (0x52)
- The text control has a maximum buffer size management to prevent overflow
- Related to opcode 340 (user join) and 310 (voice group join) for voice chat system
- Sound notification uses ID `0x179` (377 decimal)

---

### Opcode 351 (0x15F) - Voice Group Admin/System Broadcast



**Purpose**: Receives an admin broadcast or system announcement message within a voice group. Unlike regular text messages (opcode 350), these messages are displayed with special formatting (bold, dark blue text) to distinguish them from normal chat.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Group ID (converted via `htonl`) |
| 4 | 4 | uint32 (big-endian) | Sender/admin user ID (converted via `htonl`) |
| 8 | N | string (null-terminated) | Broadcast message text |

**Parsing flow**:
1. Read 4 bytes as group ID (big-endian, convert with `htonl`)
2. Read 4 bytes as sender ID (big-endian, convert with `htonl`)
3. Read remaining `payload_size - 8` bytes as message text
4. Null-terminate the message
5. Call  with group_id to find the voice group window
6. If group window found (non-NULL):
   - Set message text in chat edit control (dialog item `0x44D` / 1101)
   - Get text length via `EM_GETTEXTLENGTHEX` (0x437)
   - Apply CHARFORMAT with bold + dark blue color
   - Move cursor to end of text

**Text formatting (CHARFORMAT structure)**:
```c
charformat.cbSize = 0x3C;           // 60 bytes - CHARFORMAT size
charformat.dwMask = 0x40000003;     // CFM_COLOR | CFM_BOLD | CFM_ITALIC
charformat.dwEffects = 1;           // CFE_BOLD
charformat.crTextColor = 0x7F0000; // Dark blue (COLORREF: BGR)
```

**Windows messages used**:
- `EM_GETTEXTLENGTHEX` (0x437) - Get text length
- `EM_SETCHARFORMAT` (0x444 / 1092) - Apply character formatting
- `EM_SETSEL` (0xB1 / 177) with wParam=-1 - Move cursor to end

**Text control**:
- Dialog item ID: `0x44D` (1101 decimal)
- RichEdit control for formatted text display

**Error messages**:
- "Paltalk Offline" (multiple read failures)

**Example payload** (hex):
```
00 00 04 D2   00 00 00 01   53 79 73 74 65 6D 20 6D 65 73 73 61 67 65 00
└─────┬─────┘ └─────┬─────┘ └────────────────────┬────────────────────┘
group_id=1234   admin_id=1          "System message\0"
```

**Notes**:
- Distinct from opcode 350 (regular text chat) by its special formatting
- Messages appear in bold dark blue to stand out as administrative announcements
- Used for system notifications, admin broadcasts, or room announcements
- The color 0x7F0000 in COLORREF (BGR) format = RGB(0, 0, 127) = dark blue
- Same binary payload structure as opcode 350, only the display formatting differs
- Control 0x44D is separate from regular chat control 0x47B used in opcode 350

---

### Opcode 355 (0x163) - Voice Group User Mic/Speaking Status

 → 

**Purpose**: Updates a user's microphone or speaking status in a voice group. Indicates whether a user is currently speaking (has the mic) or has released it.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Group ID (converted via `htonl`) |
| 4 | 2 | uint16 (big-endian) | Status flag (converted via `htons`): non-zero=speaking, 0=not speaking |
| 6 | 4 | uint32 (big-endian) | User ID (converted via `htonl`) |

**Minimum payload size**: 10 bytes (0x0A)

**Parsing flow**:
1. Verify payload is at least 10 bytes
2. Read 4 bytes as group ID (big-endian, convert with `htonl`)
3. Read 2 bytes as status flag (big-endian, convert with `htons`)
4. Read 4 bytes as user ID (big-endian, convert with `htonl`)
5. Call  with (group_id, user_id, status_flag)

**Processing** ():
1. Look up group window with group_id
2. If group not found, return
3. Get user list head from `[group+0xA0C]`
4. Iterate through user list, comparing `[user+0x20C]` with user_id
5. When user found:
   - If status_flag non-zero (speaking):
     - Set `[user+0x224] = 1` (speaking flag)
     - If user is self (`Value` global), set `a global = 1`
   - If status_flag zero (not speaking):
     - Set `[user+0x224] = 0`
     - If user is self, set `a global = 0`
6. Set `[user+0x230] = 0xFFFFFFFE` (-2)
7. Update ListView control (dialog item `0x44E`):
   - Send `LVM_FINDITEM` (0x110D) to find user item
   - Send `LVM_UPDATE` (0x1114) to refresh display
8. If user is self, update "&Request" button (dialog item `0x47C`)

**Icon indices based on status**:
- Speaking (status != 0): Image indices 8 (base) or 18 (with flag at offset 0x238)
- Not speaking (status == 0): Image indices 9 (base) or 19 (with flag)

**UI controls updated**:
- Dialog item `0x44E` (1102): User ListView showing speaking indicators
- Dialog item `0x47C` (1148): "&Request" button (microphone request)

**Windows messages used**:
- `LVM_FINDITEM` (0x110D) - Find user in ListView
- `LVM_UPDATE` (0x1114) - Refresh user's ListView entry
- `0x705` / `0x707` - Custom messages for button state

**Error messages**:
- "Paltalk Offline" (multiple read failures)

**Example payload** (hex):
```
00 00 04 D2   00 01   00 00 13 88
└─────┬─────┘ └──┬─┘  └─────┬─────┘
group_id=1234  status=1   user_id=5000
              (speaking)
```

**Example (user stopped speaking)**:
```
00 00 04 D2   00 00   00 00 13 88
└─────┬─────┘ └──┬─┘  └─────┬─────┘
group_id=1234  status=0   user_id=5000
              (not speaking)
```

**Notes**:
- Part of the voice group system with opcodes 310, 312, 315, 320, 340, 350, 351
- Updates the visual indicator showing who is currently speaking
- When it's the local user, also updates the microphone request button state
- The icon change provides visual feedback for voice activity
- Related to opcode 312 (voice group user info) for user state management

---

### Opcode 360 (0x168) - Voice Group Invite



**Purpose**: Receives an invitation from another user to join a voice group. Displays a dialog asking the user to accept or decline the invitation.

**Payload structure**:

Uses `\n` (newline) delimiter for key=value pairs.

**Fields** (newline-separated, each as `key=value`):
| Key | Type | Description |
|-----|------|-------------|
| `group_id` | string | Group ID to join (converted to int via `atoi`) |
| `group_name` | string | Display name of the group |
| `first` | string | Inviter's first name |
| `last` | string | Inviter's last name |
| `nickname` | string | Inviter's nickname |
| `uid` | integer | Inviter's user ID (converted via `atoi`) |
| `type` | integer | Group type (converted via `atoi`, default -1) |
| `lock` | any | Lock status - if present, group is password protected |

**Parsing flow**:
1. Read entire payload as string
2. Null-terminate payload
3. Split by `\n` delimiter using `strtok`
4. For each line, split on `=` to get key and value
5. Match keys: `group_id`, `group_name`, `first`, `last`, `nickname`, `uid`, `type`, `lock`
6. Required fields: `group_id`, `first`, `last`, `nickname`
7. Check if user is already in the group
   - If already in group, return immediately (no dialog)
8. Format invite message using string ID `0x2B8` (696) with `nickname` and `group_name`
9. Show "Group Invite!" dialog (template `0x136`)

**Dialog behavior**:
- Title: "Group Invite!"
- Dialog template: `0x136` (310 decimal)
- Dialog procedure: 
- If user clicks Yes (return 6):
  - If `lock` field was present: negate `(type + 1)` and pass to 
  - Otherwise: pass `(type + 1)` to 
  - Calls  to initiate join
- If user clicks No or closes (-1):
  - Calls  (likely to notify inviter of decline)

**Error messages**:
- "Paltalk Offline" (read failure)

**Example payload**:
```
group_id=1234
group_name=Fun Chat Room
first=John
last=Doe
nickname=johndoe
uid=5678
type=0
```

**Example payload (locked room)**:
```
group_id=1234
group_name=Private Room
first=John
last=Doe
nickname=johndoe
uid=5678
type=0
lock=Y
```

**Notes**:
- Part of the voice group system with opcodes 310, 320, 340, 350, 351, 355
- The invite dialog shows who is inviting and to which room
- If user is already in the target group, the invite is silently ignored
- The `lock` field presence (not value) determines if room requires password
- When locked, the type is negated to signal password-protected join flow
- Related to opcode 310 (voice group join) which handles the actual join process

---

### Opcode 370 (0x172) - Voice Group Admin Promotion

 → 

**Purpose**: Notifies the user that they have been promoted to administrator of a voice group. Updates the window title and sets admin privileges.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Group ID (converted via `htonl`) |

**Minimum payload size**: 4 bytes

**Parsing flow**:
1. Verify payload is at least 4 bytes
2. Read 4 bytes as group ID (big-endian, convert with `htonl`)
3. Call  with group_id

**Processing** ():
1. Look up group window with group_id
2. If group not found, return
3. Format message: "You are now an administrator of the %s ..." (with group name)
4. Display MessageBox with the message (uType `0x40030` = MB_OK | MB_ICONINFORMATION | MB_TOPMOST)
   - Caption loaded from string ID `0x11F` (287)
5. Set admin flag: `[group+0xA4] = 1`
6. Get current window title via `GetWindowTextA`
7. If "(ADMINISTRATOR)" not already in title:
   - If `[group+0x84]` is 0: append " - (ADMINISTRATOR)" to window title
   - Update window title via `SetWindowTextA`
8. Call  to update permissions

**Window title update**:
- Appends " - (ADMINISTRATOR)" to the voice group window title
- Only appends if not already present (prevents duplicate text)
- Example: "Music Room" → "Music Room - (ADMINISTRATOR)"

**Error messages**:
- "Paltalk Offline" (read failure)

**Example payload** (hex):
```
00 00 04 D2
└─────┬─────┘
group_id=1234
```

**Notes**:
- Part of the voice group admin system with opcodes 355, 360, 900
- Provides visual feedback that user has admin privileges
- The window title change makes it clear to user they have elevated permissions
- Admin status stored at offset `0xA4` in the group structure
- Related to opcode 900 (admin permissions) which sets specific permission flags

---

### Opcode 372 (0x174) - Voice Group User Hand Raised Status

 → 

**Purpose**: Updates the "hand raised" status for a user in a voice group. When a user raises their hand (to request to speak), their name in the user list gets an '@' prefix. When they lower their hand, the '@' is removed.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Group ID (converted via `htonl`) |
| 4 | 4 | uint32 (big-endian) | User ID (converted via `htonl`) |
| 8 | 2 | uint16 (big-endian) | Status flag (converted via `htons`) |

**Total payload size**: 10 bytes

**Status flag values**:
- `0` = Hand lowered (remove '@' prefix)
- `≥1` = Hand raised (add '@' prefix)

**Parsing flow**:
1. Read 4 bytes as group_id (big-endian, convert with `htonl`)
2. Read 4 bytes as user_id (big-endian, convert with `htonl`)
3. Read 2 bytes as status (big-endian, convert with `htons`)
4. Call 

**Processing** ():
1. Look up group window with group_id
2. Look up user in group with (group_id, user_id)
3. Get control 0x44E (ListView - user list)
4. Store status at offset `0x22C` in user structure
5. Find user in ListView using LVM_GETITEMTEXT (0x110C)
6. If status ≥ 1 and name doesn't start with '@':
   - Prepend '@' to username
7. If status = 0 and name starts with '@':
   - Remove '@' prefix from username
8. Find item in ListView using LVM_FINDITEM (0x110D)
9. Call InvalidateRect to refresh the control

**Visual effect**:
- User list displays: `@JohnDoe` when hand raised
- User list displays: `JohnDoe` when hand lowered

**Error messages**:
- "Paltalk Offline" (read failure at any stage)

**Example payload** (hex):
```
00 00 04 D2  00 00 01 A4  00 01
└─────┬─────┘└─────┬─────┘└──┬──┘
group_id=1234 user_id=420  status=1 (hand raised)
```

**Notes**:
- Related to opcode 355 (mic/speaking status) which also updates user list indicators
- The '@' prefix is a visual indicator in the user list
- Offset 0x22C in the user structure stores the hand-raised state
- This is typically triggered when a user clicks a "raise hand" button to request speaking privileges

---

### Opcode 380 (0x17C) - Voice Group Kick/Bounce Notification

 → 

**Purpose**: Notifies a user they have been kicked (bounced) from a voice group. Closes the room window and displays a message explaining the reason.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Group ID (converted via `htonl`) |
| 4 | 4 | uint32 (big-endian) | User ID of kicked user (converted via `htonl`) |
| 8 | N | string (null-terminated) | Kick reason/message text |

**Minimum payload size**: 9 bytes (8 + 1 for null terminator)

**Parsing flow**:
1. Read 4 bytes as group_id (big-endian, convert with `htonl`)
2. Read 4 bytes as user_id (big-endian, convert with `htonl`)
3. Read remaining `payload_size - 8` bytes as message text
4. Null-terminate message
5. Call 

**Processing** ():
1. Look up user in group via 
2. If user found:
   - Copy first name from offset `0x80` to local buffer
   - Copy nickname from offset `0x100` to local buffer
3. If user not found:
   - Use "User" and "Unknown" as placeholders
4. Look up group window via 
5. If group window found:
   - Send `WM_CLOSE` (0x10) to close the room window
   - Display MessageBox with:
     - Caption: String ID `0xF0` (240) - likely "Notice" or similar
     - Text: The kick reason message from payload
     - uType: `0x40030` (MB_OK | MB_ICONINFORMATION | MB_TOPMOST)

**Window behavior**:
- The room window is closed automatically via WM_CLOSE
- User sees a popup explaining why they were kicked
- The message is topmost to ensure user sees it

**Error messages**:
- "Paltalk Offline" (read failure at any stage)

**Example payload** (hex):
```
00 00 04 D2  00 00 13 88  59 6F 75 20 68 61 76 65 20 62 65 65 6E 20 6B 69 63 6B 65 64 00
└─────┬─────┘└─────┬─────┘└────────────────────────┬──────────────────────────────────┘
group_id=1234 user_id=5000         "You have been kicked\0"
```

**Notes**:
- Related to opcode 370 (admin promotion) and 900 (admin permissions with `bounce=` field)
- The admin who performs the kick can provide a custom reason message
- This is the "bounce" action in Paltalk's moderation system
- The user's room window closes immediately, preventing further participation
- User ID in payload may be redundant (client already knows own ID) but allows server to specify target

---

### Opcode 381 (0x17D) - Voice Group "Red Dot" (Microphone Revoked)

 →  → 

**Purpose**: Notifies that a user has been "red dotted" - their microphone has been revoked/taken away in a voice group. This is typically triggered by an admin action to stop a user from speaking. The term "red dot" refers to the visual indicator showing the user can no longer speak.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Group ID (converted via `htonl`) |
| 4 | 4 | uint32 (big-endian) | User ID whose mic is being revoked (converted via `htonl`) |

**Minimum payload size**: 8 bytes

**Parsing flow**:
1. Verify payload is at least 8 bytes
2. Read 4 bytes as group_id (big-endian, convert with `htonl`)
3. Read 4 bytes as user_id (big-endian, convert with `htonl`)
4. Call  → 
5. Call  to update ListView

**Processing** ():
1. Look up group window via 
2. Get user list head from `[group+0xA0C]`
3. Iterate through users comparing `[user+0x20C]` with user_id
4. Check if group type is 1 or 3 at `[group+0x84]` (voice room types)
5. When user found:
   - Set `[user+0x224] = 0` (speaking flag OFF)
   - If user is self (`Value` global), set `a global = 0`
   - Set `[user+0x230] = 0xFFFFFFFE` (-2)
6. Calculate icon indices based on offset 0x238 flag:
   - Icon index: 9 (no flag) or 19 (with flag) - non-speaking icons
7. Update ListView:
   - Send `LVM_FINDITEM` (0x110D) to find user item
   - Update item appearance

**ListView update** ():
1. Look up group window via 
2. Send `LVM_SETIMAGELIST` (0x110B) with wParam=9 to dialog item 0x44E
3. Send message 0x1115 to refresh ListView

**Error messages**:
- "Paltalk Offline" (read failure at any stage)

**Example payload** (hex):
```
00 00 04 D2  00 00 13 88
└─────┬─────┘└─────┬─────┘
group_id=1234 user_id=5000
```

**Notes**:
- Known as "red dotting" a user in Paltalk terminology
- Opposite action to opcode 355 (mic granted/speaking status)
- Part of admin moderation - admins can "red dot" users to revoke their speaking ability
- When user_id = -1 (0xFFFFFFFF), affects all users (red dot everyone)
- Updates the user's icon in the ListView to show the red dot (non-speaking status)
- If the affected user is the local user, also updates the local mic state (`a global = 0`)
- Related to opcode 900 (admin permissions with `mike=` field)

---

### Opcode 396 (0x18C) - Voice Group User Video/Webcam Status

 → 

**Purpose**: Updates a user's video/webcam status in a voice group. Controls whether video-related context menu options are available for that user.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Group ID (converted via `htonl`) |
| 4 | 4 | uint32 (big-endian) | User ID (converted via `htonl`) |
| 8 | 2 | uint16 (big-endian) | Video status flag (converted via `htons`) |

**Total payload size**: 10 bytes

**Status flag values**:
- `0` = Video/webcam OFF
- `≥1` = Video/webcam ON (converted to boolean 1)

**Parsing flow**:
1. Read 4 bytes as group_id (big-endian, convert with `htonl`)
2. Read 4 bytes as user_id (big-endian, convert with `htonl`)
3. Read 2 bytes as status (big-endian, convert with `htons`)
4. Call 

**Processing** ():
1. Look up group window via 
2. Look up user in group via 
3. Get control 0x44E (ListView - user list)
4. Convert status to boolean (0 or 1) using `neg/sbb/neg` sequence
5. Store boolean at offset `0x21C` in user structure
6. Call `InvalidateRect` to refresh the ListView

**Context menu effect**:
- When offset 0x21C is set (video ON), certain menu items are available
- When offset 0x21C is 0 (video OFF), menu items 0xED, 0xEE, 0xEF (237-239) are deleted from context menu
- These menu items are likely "View Webcam", "Video Chat", etc.

**Error messages**:
- "Paltalk Offline" (read failure at any stage)

**Example payload** (hex):
```
00 00 04 D2  00 00 13 88  00 01
└─────┬─────┘└─────┬─────┘└──┬──┘
group_id=1234 user_id=5000  status=1 (video ON)
```

**Notes**:
- Similar payload structure to opcode 372 (hand raised) and 381 (red dot)
- Part of the voice group video feature set
- Controls visibility of video-related context menu actions
- Related to opcode 900 (admin permissions with `video=` field)
- Offset 0x21C is initialized to 0 when user joins group

---

### Opcode 397 (0x18D) - Voice Group "Un-Red-Dot" - Microphone Granted

 →  → 

**Purpose**: Grants microphone permission to a user in a voice group. This is the opposite of opcode 381 ("red dot"). When a user is "un-red-dotted", they regain the ability to speak in the voice room.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Group ID (converted via `htonl`) |
| 4 | 4 | uint32 (big-endian) | User ID (converted via `htonl`) |

**Total payload size**: 8 bytes

**Parsing flow**:
1. Validate payload size ≥ 8 bytes
2. Read 4 bytes as group_id (big-endian, convert with `htonl`)
3. Read 4 bytes as user_id (big-endian, convert with `htonl`)
4. Call  → 
5. Call  to resort/update ListView

**Processing** ():
1. Look up group window via 
2. Get room state from offset `0x84` in group structure
3. Iterate through user list (offset `0xA0C`)
4. Find user where `[user+0x20C]` matches user_id (or -1 for all users)
5. Check if user's mic is currently OFF (`[user+0x224] == 0`)
6. Set `[user+0x224] = 1` (speaking/mic flag ON - granted permission)
7. Set `[user+0x230] = -2` (state changed flag)
8. If this is local user, set global `a global = 1`
9. Update ListView icon index based on `[user+0x238]` flag
10. Send ListView messages:
    - `0x110D` (LVM_SETITEM) to update item
    - `0x1114` (custom) to refresh display
11. If local user, update button text to "&Request"

**UI effect**:
- User can now speak in the voice room
- User's icon in the ListView changes to indicate mic permission
- If local user, the "Request" button is re-enabled
- Messages 0x705/0x707 sent to control 0x47C for local user state

**Error messages**:
- "Paltalk Offline" (read failure at any stage)

**Example payload** (hex):
```
00 00 04 D2  00 00 13 88
└─────┬─────┘└─────┬─────┘
group_id=1234 user_id=5000
```

**Notes**:
- Opposite of opcode 381 ("red dot" - microphone revoked)
- Same payload structure as opcode 381 (8 bytes, group_id + user_id)
- User structure offsets:
  - `0x20C`: user_id
  - `0x224`: speaking/mic permission flag (0=revoked/red-dotted, 1=granted)
  - `0x230`: state flag (set to -2 when changed)
  - `0x238`: icon selection flag
- ListView control `0x44E` for user list display
- Button control `0x47C` for Request mic button
- Typically sent by room admin/moderator to grant speaking permission

---

### Opcode 399 (0x18F) - Voice Group User "On Hold" Status Cleared

 → 

**Purpose**: Clears the "on hold" status for a user in a voice group. The offset 0x228 in the user structure appears to represent a temporary hold/pause state. When cleared, the user's normal microphone status is restored based on their 0x224 flag.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Group ID (converted via `htonl`) |
| 4 | 4 | uint32 (big-endian) | User ID (converted via `htonl`) |

**Total payload size**: 8 bytes

**Parsing flow**:
1. Validate payload size ≥ 8 bytes
2. Read 4 bytes as group_id (big-endian, convert with `htonl`)
3. Read 4 bytes as user_id (big-endian, convert with `htonl`)
4. Call 

**Processing** ():
1. Look up group window via 
2. Look up user in group via 
3. Set `[user+0x228] = 0` (clear on-hold status)
4. Check if user type at `[user+0x234]` is 4 or 0xE - if so, skip further processing
5. Calculate new state based on `[user+0x224]` (mic permission):
   - If mic ON (0x224 != 0): state = -2
   - If mic OFF (0x224 == 0): state = -3
6. Store state at `[user+0x230]`
7. Calculate icon indices based on:
   - Base: 8 (mic ON) or 9 (mic OFF) based on `[user+0x224]`
   - Add 10 if `[user+0x238]` flag is set
8. Update ListView control 0x44E with `LVM_SETITEM` (0x110D)
9. Send messages 0x705/0x707 to button control 0x47C
10. Set button text to "&Request"

**User structure offsets**:
- `0x224`: speaking/mic permission flag
- `0x228`: on-hold status (0=normal, 1=on hold)
- `0x230`: state flag
- `0x234`: user type
- `0x238`: icon modifier flag

**Icon indices**:
- When `[user+0x228]` is set, icon index 7 is used (on-hold indicator)
- When cleared, icon is based on mic status (8/9 or 18/19)

**Error messages**:
- "Paltalk Offline" (read failure at any stage)

**Example payload** (hex):
```
00 00 04 D2  00 00 13 88
└─────┬─────┘└─────┬─────┘
group_id=1234 user_id=5000
```

**Notes**:
- Same payload structure as opcodes 381 (red dot) and 397 (un-red-dot)
- The "on hold" state (offset 0x228) appears to be a temporary pause separate from red-dotting
- User types 4 and 0xE (14) have special handling - processing skipped for these
- Related to voice group moderation features
- Updates the Request button state after clearing hold

---

### Opcode 400 (0x190) - User State Changed Notification



**Purpose**: Notifies of a state change for a user. Contains a sub-state code that determines which specific action to take.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | User ID (converted via `ntohl`) |
| 4 | 4 | uint32 (big-endian) | State code (converted via `ntohl`) |

**Total payload size**: Exactly 8 bytes (error if not)

**State codes** (switch on second field):
| Code | Action |
|------|--------|
| 0 | Call  |
| 30 | Call  +  |
| 50 | Call  +  |
| 70 | Call  |
| 1-29, 31-49, 51-69, >70 | Default case (no action) |

**Parsing flow**:
1. Validate payload size == 8 bytes exactly
2. Read 4 bytes as user_id (big-endian, convert with `ntohl`)
3. Read 4 bytes as state_code (big-endian, convert with `ntohl`)
4. Switch on state_code to determine action

**Error messages**:
- "OhOH!" / "Bad length on state changed" - payload not exactly 8 bytes
- String ID `0x172` (370) - read failure

**Example payload** (hex):
```
00 00 13 88  00 00 00 1E
└─────┬─────┘└─────┬─────┘
user_id=5000  state=30
```

**Notes**:
- Strict 8-byte payload requirement
- Different sub-handlers process specific state transitions
- Related to user presence/status changes in the buddy system

---

### Opcode 410 (0x19A) - User Profile/Settings Response (Login)

Part of the login flow. Server sends user profile settings and capabilities after successful authentication. The handler parses numerous key=value fields to configure the client.

**Payload format**: Key=value pairs, delimiter varies by field type.

**Special handler behavior**:
- After processing, sets `a global = 1` (login complete flag)

**Capability flags parsed** (reversed strings in binary):
| Reversed | Actual | Description |
|----------|--------|-------------|
| `Y?1diap` | `paid1?Y` | Paid account type 1 |
| `6?1diap` | `paid1?6` | Paid account type 6 |
| `on?srennab` | `banners?no` | Banner ads disabled |
| `?nimda` | `admin?` | Admin privileges |
| `?pus` | `sup?` | Super user privileges |

**Profile fields parsed** (key=value format):
| Field | Description |
|-------|-------------|
| `aol=` | AOL account link status |
| `aolh=` | AOL account handle |
| `aolr=` | AOL registration status |
| `aoll=` | AOL link status |
| `aolv=` | AOL verification |
| `bei=` | Unknown (possibly billing/email ID) |
| `bep=` | Unknown (possibly billing/email preference) |
| `bwp=` | Unknown (possibly bandwidth preference) |
| `cvi=` | Client version info |
| `rmenu=` | Right-click menu options |
| `insta=` | Instant message settings |
| `get_offers_from_us=` | Marketing opt-in status |
| `privacy=` | Privacy settings |
| `ph=N` | Phone number status (N=none) |
| `random=` | Randomization settings |
| `verified=` | Account verification status |

**Error messages**:
- "Paltalk Offline" (read failure)

**Notes**:
- This is a critical login-time opcode that configures user session
- Sets `a global = 1` to indicate login is complete
- Very large handler (~0x1900 bytes) due to many fields being parsed
- Related to opcode 1140/0x474 (auth challenge) in the login sequence
- Creates multiple dialogs based on settings received

---

### Opcode 412 (0x19C) - Group List Data (Login)



**Purpose**: Part of the login flow. Receives group/room list data in a specific format. Entries matching "list=2" are processed into the global group array.

**Payload structure**:
- Delimiter: `0xC8` (200 decimal) for outer entries
- Inner delimiter: `\n` (newline) for key=value pairs

**Parsing flow**:
1. Initialize group array at a global (128 entries, stride 0x10C = 268 bytes)
   - Set all IDs to `0xFFFFE5F6` (-6666) to mark as empty
2. Split payload by delimiter `0xC8` using `strtok`
3. For each entry, call :
   - Check if entry contains "list=2"
   - If not found, skip entry
   - Split entry by `\n` delimiter
   - Call  for each key=value pair to populate group structure
   - If any field was successfully parsed, increment a global (group count)

**Group structure** (at a global, stride 0x10C):
| Offset | Size | Description |
|--------|------|-------------|
| 0x00 | 4 | Group ID (0xFFFFE5F6 = empty) |
| ... | ... | Other group fields |

**Error messages**:
- "Paltalk Offline" (read failure)

**Example payload**:
```
list=2
group_id=1234
name=My Room<0xC8>list=2
group_id=5678
name=Another Room
```

**Notes**:
- Part of the login sequence after authentication
- Populates the initial group list shown to the user
- Only processes entries with "list=2" marker
- Maximum 128 groups in the array
- Related to opcodes 330-334 which update groups after login

---

### Opcode 415 (0x19F) - Parental Controls Reset

 → 

**Purpose**: Resets parental control settings for the current user. The server sends a user_id, and if it matches the local user, parental controls are disabled/reset.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | N | string (null-terminated) | User ID as ASCII decimal string |

**Parsing flow**:
1. Read entire payload as string
2. Null-terminate the string
3. Call  with mode 0x0C to parse user ID
4. Convert string to integer with `atoi`
5. Compare result with `Value` (current user ID)
6. If equal, process reset parental controls

**Parental controls reset** ():
1. Sets multiple global flags to default values:
   - `a global = 0`
   - `a global = 0`
   - `Data = 1` (primary enable flag)
   - `a global = 1`
   - `a global = 1`
   - `a global = 1`
   - `a global = 1`
   - `a global = 1`
   - `a global = 1`
   - `a global = 1`
   - `a global = 0`
   - `a global = 0`
   - `a global = 1`
   - `a global = 1`
2. Clears buffers at two internal buffers (20 bytes each)
3. Opens registry key `HKEY_CURRENT_USER\Software`
4. Deletes registry key `cGF1ZW50Y83aWxDb250cm9scw0K` (obfuscated "ParentalControls")
5. Closes registry handle

**Registry operation**:
- Key: `HKEY_CURRENT_USER\Software\cGF1ZW50Y83aWxDb250cm9scw0K`
- Access: `0xF003F` (KEY_ALL_ACCESS)
- Operation: Delete key

**Example payload** (ASCII):
```
12345
```
Where 12345 is the user ID to reset controls for.

**Notes**:
- Only affects current user if payload user_id matches `Value`
- The registry key name is obfuscated (base64-like encoding)
- Sets most control flags to 1 (enabled/allowed)
- Part of the parental control management system
- Server-initiated reset of client-side restrictions

---

### Opcode 420 (0x1A4) - Group Name Update

 → 

**Purpose**: Updates a group/room name in the ListView display. Server sends a group ID and new name, client finds and updates the matching entry.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 2 | uint16 (big-endian) | Group ID (converted via `ntohs`) |
| 2 | N | string (null-terminated) | New group name |

**Parsing flow**:
1. Read 2 bytes as group_id (big-endian, convert with `ntohs`)
2. Read remaining bytes as new group name string
3. Call 

**ListView update** ():
1. Check if global `wParam` (dialog handle) is 0 - if so, skip
2. Get item count from ListView control 0x44E using `LVM_GETITEMCOUNT` (0x1004)
3. Iterate through all items:
   - Get item text using `LVM_GETITEM` (0x102D)
   - Compare with group name in global array at `a global[i*0x10C + 4]`
   - If group ID at `a global[i*0x10C]` matches payload group_id:
     - Update item text using `LVM_SETITEM` (0x102E)
     - Set new name from payload

**ListView messages used**:
- `0x1004` (LVM_GETITEMCOUNT) - Get number of items
- `0x102D` (LVM_GETITEM) - Get item data
- `0x102E` (LVM_SETITEM) - Set item data

**Group structure** (at a global, stride 0x10C):
| Offset | Size | Description |
|--------|------|-------------|
| 0x00 | 4 | Group ID |
| 0x04 | 256 | Group name string |

**Example payload** (hex):
```
04 D2  4E 65 77 20 52 6F 6F 6D 00
└──┬─┘ └──────────┬─────────────┘
group_id=1234   "New Room\0"
```

**Notes**:
- Used to dynamically update group names without full list refresh
- Searches by group ID, not by position
- Related to opcodes 330 (group list) and 331 (member count update)
- Only updates if group exists in local array

---

### Opcode 443 (0x1BB) - File Transfer Hangup/Cancel



**Purpose**: Notifies that a file transfer has been cancelled or hung up. Displays a message to the user and cleans up transfer state.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | User ID (converted via `htonl`) |

**Total payload size**: Exactly 4 bytes

**Parsing flow**:
1. Validate payload size == 4 bytes
2. Read 4 bytes as user_id (big-endian, convert with `htonl`)
3. Check global transfer states (a global, a global, a global)
4. If transfer was active:
   - Display MessageBox with hangup notification (string IDs 0x1A9, 0x1AA)
   - Send `WM_CLOSE` (0x10) to transfer window if exists
   - Set `a global = 1` (transfer ended flag)
5. Look up user via 
6. If user found and not currently online (offset 0x28C == 0):
   - Format notification message with username
   - Create/show notification dialog

**Error messages**:
- "could not receive transfer hangup info" (payload size != 4 or read failure)

**Global state variables**:
- a global: Active outgoing transfer user
- a global: Transfer state flag
- a global: Active incoming transfer user
- a global: Transfer ended flag
- a global: Incoming transfer ended flag
- a global: Transfer dialog window handle

**Notes**:
- Part of the P2P file transfer system with opcodes 444, 445, 449-451
- Handles both incoming and outgoing transfer cancellations
- Shows different messages based on transfer direction

---

### Opcode 444 (0x1BC) - File Transfer Connection Info



**Purpose**: Provides connection details for establishing a P2P file transfer. Contains IP and port information for direct connection.

**Error messages**:
- "Trouble receiving file transfer connect info" (read failure)

**Notes**:
- Part of the P2P file transfer system
- Works with opcodes 443 (hangup), 445, 449-451
- Contains network endpoint information for direct P2P connection

---

### Opcode 445 (0x1BD) - User P2P Connection Info



**Purpose**: Provides P2P connection details for direct user communication. Parses `ip=` and `port=` fields.

**Payload format**: Key=value pairs separated by newline (`\n`) and equals (`=`).

**Fields parsed**:
| Field | Description |
|-------|-------------|
| `ip` | IP address for P2P connection |
| (other fields) | Port and additional connection info |

**Error messages**:
- "Trouble receiving user connect info" (read failure)

**Notes**:
- Part of the P2P connection system
- Used for direct user-to-user communication (voice, video, file transfer)
- Related to opcodes 449, 450 which have similar functionality

---

### Opcode 449 (0x1C1) - User P2P Connection Info (Host:Port)



**Purpose**: Provides P2P connection details in `%s:%d` (host:port) format.

**Error messages**:
- "Trouble receiving user connect info" (read failure)

**Notes**:
- Alternative format to opcode 445
- Uses `host:port` string format instead of key=value

---

### Opcode 450 (0x1C2) - User P2P Connection Info (Extended)



**Purpose**: Provides extended P2P connection details including `ip=`, `port=`, and `wmsg` fields.

**Payload format**: Key=value pairs separated by newline (`\n`) and equals (`=`).

**Fields parsed**:
| Field | Description |
|-------|-------------|
| `ip` | IP address for P2P connection |
| `wmsg` | Windows message data/type |
| (other fields) | Port and additional connection info |

**Error messages**:
- "Trouble receiving user connect info" (read failure)

**Notes**:
- Most detailed P2P connection info opcode
- Includes `wmsg` field for message-based communication
- Related to opcodes 445, 449

---

### Opcode 451 (0x1C3) - P2P Hangup/Disconnect



**Purpose**: Notifies that a P2P connection has been hung up or disconnected.

**Error messages**:
- "could not receive hangup info" (read failure)

**Notes**:
- General P2P hangup notification (not specific to file transfer)
- Used for voice, video, or other P2P connections
- Counterpart to connection opcodes 445, 449, 450

---

### Opcode 500 (0x1F4) - Block/Ignore Failure Notification



**Purpose**: Notifies the user that a block/ignore operation failed or provides information about a blocking status change. Displays a message to the user with details.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | User ID (converted via `htonl`) |
| 4 | 2 | uint16 (big-endian) | Status flag (converted via `htons`) |
| 6 | N | string (null-terminated) | Message text to display |

**Minimum payload size**: 6 bytes + message

**Parsing flow**:
1. Read 4 bytes as user_id (big-endian, convert with `htonl`)
2. Read 2 bytes as status (big-endian, convert with `htons`)
3. Read remaining bytes as message text
4. Call  to update state
5. Look up user via 
6. If user found:
   - Set `[user+0x294] = status_bool` (blocked status)
   - Invalidate control 0x439 to refresh display
7. Call  for additional processing
8. Display MessageBox with message text (string ID 0x173 for caption)

**Status conversion**:
- Status is converted to boolean using `neg/sbb/neg` sequence
- Non-zero becomes 1, zero stays 0

**User structure offset**:
- `0x294`: Blocked/ignored status flag

**Error messages**:
- "could not receive blocking failure info" (read failure at any stage)

**Example payload** (hex):
```
00 00 13 88  00 01  55 73 65 72 20 62 6C 6F 63 6B 65 64 00
└─────┬─────┘└──┬─┘ └──────────────┬─────────────────────┘
user_id=5000  status=1   "User blocked\0"
```

**Notes**:
- Part of the block/ignore system with opcode 510
- Updates both local state and UI
- MessageBox shows server-provided explanation message
- Control 0x439 likely displays blocked user icons

---

### Opcode 510 (0x1FE) - Block/Ignore List Update



**Purpose**: Updates the block/ignore list with multiple entries. Server sends a list of users to be added to the ignore list.

**Payload format**: Entries separated by delimiter `0xC8` (200 decimal).

**Parsing flow**:
1. Allocate buffer (payload size + 1)
2. Read entire payload as string
3. Send message `0x184` to control `0x4E0` to clear list (wParam=0, lParam=0)
4. Split payload by delimiter `0xC8` using `strtok`
5. For each entry:
   - Call  to process
6. Mark end of list at `a global[count]`
7. Free buffer

**Global data structures**:
- a global: Dialog handle for ignore list window
- a global: Ignore list array (indexed by entry number)

**Control messages**:
- Control `0x4E0` (1248 decimal): Ignore list ListView/ListBox
- Message `0x184`: Clear list (LB_RESETCONTENT or custom)

**Error handling**:
- String ID `0x1AC` (428): Read failure message
- Shows "OhOh!" MessageBox on error

**Example payload**:
```
user1@example.comÈuser2@example.comÈuser3@example.com
```
Where `È` is the delimiter byte (0xC8).

**Notes**:
- Part of the block/ignore system with opcode 500
- Clears and repopulates the entire ignore list
- Each entry is processed by  which likely parses user info
- Related to user profile offset 0x294 (blocked status)

---

### Opcode 660 (0x294) - New-Style Instant Message



**Purpose**: Receives a new-style instant message with extended formatting and fields. Supports forced display mode and both regular and whisper message types.

**Payload format**: Key=value pairs separated by newline (`\n`).

**Fields parsed**:
| Field | Description |
|-------|-------------|
| `force=Y` | Force display even if user is blocked/ignored |
| `msg=` | Regular message content |
| `wmsg=` | Whisper message content |

**Parsing flow**:
1. Read entire payload as string
2. Check for `force=Y` field (bypass ignore list)
3. Find `msg=` or `wmsg=` field for message content
4. Process and display message
5. Log with "RECEIVED: " prefix

**Error messages**:
- "Not able to read new-style Instant Message" (parse failure)

**Notes**:
- Extended version of opcode 20 (basic IM)
- `force=Y` allows system messages to bypass user blocking
- Supports both regular and whisper message types
- Part of the instant messaging system

---

### Opcode 690 (0x2B2) - Capacity/Limit Setting



**Purpose**: Sets capacity or limit values for categories or groups. Server sends a numeric limit with a type indicator.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 2 | uint16 (big-endian) | Limit value (converted via `htons`) |
| 2 | 1 | char | Type: 'C' (0x43) for category, 'G' (0x47) for group |

**Total payload size**: 3 bytes

**Parsing flow**:
1. Read 2 bytes as limit value (big-endian, convert with `htons`)
2. Read 1 byte as type code
3. Switch on type:
   - `'C'` (0x43): Store value in `word_4DDF54` (category limit)
   - `'G'` (0x47): Store value in `word_4D35A0` (group limit)

**Global variables**:
- `word_4DDF54`: Category limit (default 0x64 = 100)
- `word_4D35A0`: Group limit (default 0x64 = 100)

**Error messages**:
- "Paltalk Offline" (read failure)

**Example payload** (hex):
```
00 C8  43
└──┬─┘ └┬┘
limit=200 type='C' (category)
```

**Notes**:
- Used to configure display limits
- Likely affects how many items are shown in category/group lists
- Default value appears to be 100 (0x64)

---

### Opcode 700 (0x2BC) - Video P2P Connection Info



**Purpose**: Provides P2P connection details for establishing a video chat. Contains IP, port, and user ID information.

**Payload format**: Key=value pairs separated by newline (`\n`) and equals (`=`).

**Fields parsed**:
| Field | Description |
|-------|-------------|
| `ip` | IP address for video P2P connection |
| `port` | Port number for connection |
| `uid` | User ID of the video chat partner |

**Error messages**:
- "Trouble receiving user connect info" (read failure)

**Notes**:
- Part of the video chat system with opcodes 701 (refusal) and 720 (hangup)
- Similar structure to opcodes 445, 449, 450 for other P2P types
- Used to establish direct video connection between users

---

### Opcode 701 (0x2BD) - Video Refusal/Decline



**Purpose**: Notifies that a video chat request was refused or declined by the other user.

**Error messages**:
- "could not receive video refusal info" (read failure)
- "could not receive video refusal userID" (read failure for user ID)

**Notes**:
- Part of the video chat system with opcodes 700 (connect) and 720 (hangup)
- Sent when user declines a video chat invitation
- Contains user ID of the declining user

---

### Opcode 720 (0x2D0) - Video Hangup/Disconnect



**Purpose**: Notifies that a video chat has been hung up or disconnected.

**Error messages**:
- "could not receive video hangup info" (read failure at multiple stages)

**Notes**:
- Part of the video chat system with opcodes 700 (connect) and 701 (refusal)
- Sent when video chat ends
- Counterpart to opcode 700 (video connect info)

---

### Opcode 800 (0x320) - Push URL to Group



**Purpose**: Server pushes a URL to be opened in a group's embedded browser control. This allows admins/server to navigate all users in a group to a specific webpage.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Target group ID (converted via `ntohl`) |
| 4 | N | string (null-terminated) | URL to navigate to |

**Parsing flow**:
1. Read 4 bytes as group ID (big-endian, convert with `ntohl`)
2. Allocate buffer of size `payload_size - 3` bytes
3. Read remaining `payload_size - 4` bytes as URL string
4. Null-terminate the URL string
5. Look up group by ID
6. If group found and has browser control:
   - Store URL at offset 0x608 in group structure
   - Convert URL to wide string (UTF-16)
   - Navigate embedded browser to URL (COM/OLE call)
   - Increment global URL push counter at a global

**Error messages**:
- "Not able to read targeted group ID"
- "Not able to read group targeted URL"

**Data storage**:
- URL copied to group structure at offset 0x608
- Global counter a global tracks number of URL pushes

**Example payload** (hex):
```
00 00 00 64   68 74 74 70 3A 2F 2F 65 78 61 6D 70 6C 65 2E 63 6F 6D 00
└─────┬────┘  └──────────────────────┬────────────────────────────────┘
 GroupID=100            "http://example.com\0"
```

**Notes**:
- Used for admin-pushed content or advertisements in group rooms
- Browser control is embedded in the group chat window
- Only navigates if the group window exists and has a browser control
- Counterpart to opcode 810 (push URL to individual user)

---

### Opcode 810 (0x32A) - Push URL to User



**Purpose**: Server pushes a URL to be opened in a specific user's embedded browser control. This targets an individual user rather than a group.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Target user ID (converted via `ntohl`) |
| 4 | N | string (null-terminated) | URL to navigate to |

**Parsing flow**:
1. Read 4 bytes as user ID (big-endian, convert with `ntohl`)
2. Allocate buffer of size `payload_size - 3` bytes
3. Read remaining `payload_size - 4` bytes as URL string
4. Null-terminate the URL string
5. Store URL in internal buffer
6. Call  with user ID and URL (possibly notifications/logging)
7. Look up user by ID
8. If user found and has browser control:
   - Store URL at offset 0x608 in user structure
   - Convert URL to wide string (UTF-16)
   - Navigate embedded browser to URL

**Error messages**:
- "Not able to read targeted UID"
- "Not able to read individual targeted URL"

**Data storage**:
- URL copied to internal buffer
- URL copied to user structure at offset 0x608

**Example payload** (hex):
```
00 00 03 E8   68 74 74 70 3A 2F 2F 65 78 61 6D 70 6C 65 2E 63 6F 6D 00
└─────┬────┘  └──────────────────────┬────────────────────────────────┘
 UserID=1000            "http://example.com\0"
```

**Notes**:
- Used for targeted content delivery to specific users
- May be used for personalized ads or admin-directed content
- Browser control is embedded in the user's IM/chat window
- Counterpart to opcode 800 (push URL to group)

---

### Opcode 900 (0x384) - Admin Permissions



**Delimiter**: `0xC8` (200 decimal)

**Payload fields**:
- `group=` - Group identifier
- `mike=` - Microphone permissions
- `text=` - Text chat permissions
- `video=` - Video permissions
- `bounce=` - Kick user permissions
- `ban=` - Ban user permissions

**Payload format**: Fields are separated by delimiter `0xC8` and parsed using `strtok` and `strstr`.

---

### Opcode 2104 (0x838) - Remote Registry Set



**Purpose**: Server can remotely create registry keys and set DWORD values on the client machine. The payload is encrypted using the GINGER_KEY.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 2 | uint16 (big-endian) | Encryption offset (for GINGER_KEY decryption) |
| 2 | N | encrypted string | Registry path and value (encrypted) |

**Decrypted payload format** (after GINGER_KEY decryption):
```
HIVE\Path\To\Key=VALUE
```

Where:
- First token (before `=`): Contains full registry path with backslash separators
- Second token (after `=`): DWORD value to set (as decimal string)
- Path is parsed with `\` delimiter using `strtok`

**Supported registry hives**:
- `HKEY_CURRENT_USER` (0x80000001)
- `HKEY_LOCAL_MACHINE` (0x80000002)
- `HKEY_CLASSES_ROOT` (0x80000000)
- `HKEY_USERS` (0x80000003)
- `HKEY_CURRENT_CONFIG` (0x80000005)

**Parsing flow**:
1. Read 2-byte encryption offset, convert via `htons`
2. Read remaining payload into buffer
3. Decrypt using  with GINGER_KEY and offset
4. Parse first `=` to separate path from value
5. Convert value string to DWORD via `atoi`
6. Parse hive name (first backslash-delimited token)
7. Walk remaining path components, creating keys with `RegCreateKeyExA`
8. Set final value name with `RegSetValueExA` (type REG_DWORD = 4)

**Error messages**:
- "Trouble receiving offset"
- "Trouble receiving string"

**Security concern**: This allows the server to write arbitrary registry keys on the client!

---

### Opcode 2105 (0x839) - Remote Registry Delete



**Purpose**: Server can remotely delete registry values on the client machine. The payload is encrypted using the GINGER_KEY.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 2 | uint16 (big-endian) | Encryption offset (for GINGER_KEY decryption) |
| 2 | N | encrypted string | Registry path (encrypted) |

**Decrypted payload format** (after GINGER_KEY decryption):
```
HIVE\Path\To\Key\ValueName
```

The last path component is the value name to delete.

**Supported registry hives**: Same as opcode 2104.

**Parsing flow**:
1. Read 2-byte encryption offset, convert via `htons`
2. Read remaining payload into buffer
3. Decrypt using  with GINGER_KEY and offset
4. Parse hive name (first backslash-delimited token)
5. Walk path components, opening keys with `RegOpenKeyExA`
6. Delete final value with `RegDeleteValueA`
7. Close key handles with `RegCloseKey`

**Error messages**:
- "Trouble receiving offset"
- "Trouble receiving string"

**Security concern**: This allows the server to delete arbitrary registry values on the client!

---

### Opcode 2122 (0x84A) - System Info Request



**Purpose**: Server requests system/process information from the client. The client gathers the requested data and sends it back.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 2 | uint16 (big-endian) | Info type (1 or 2) |
| 2 | 2 | uint16 (big-endian) | Secondary parameter |
| 4 | N | string | Additional data (if any) |

**Info types**:
- Type `1`: OS version-specific info gathering (different handlers for Win9x vs NT)
- Type `2`: Alternative info gathering method

**Response flow**:
1. Read payload parameters
2. Allocate large buffer (0x7D218 = 512,536 bytes)
3. Call appropriate info gathering function based on type
4. Apply simple obfuscation: `byte[i] = byte[i] - (i % 9)`
5. Send response back with opcode `0xF7B6` (-2122 decimal)

**Response opcode**: `0xF7B6` (-2122)

**Error messages**:
- "Trouble receiving offset"
- "Trouble receiving str"
- "Paltalk Offline" (send failure)

**Security concern**: This allows the server to gather system information from the client!

---

### Opcode 2200 (0x898) - Info/Notification Dialog



**Purpose**: Server can display a notification/info dialog on the client with custom content.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 2 | uint16 (big-endian) | Dialog type |
| 2 | N | string | Dialog content/message |

**Dialog types**:
- Type `1`: Displays dialog box (template 0x199) with payload content
  - Only shown if `a global == 0`
  - Uses `DialogBoxParamA` with  as dialog proc
  - Creates tooltips control for enhanced display

**Parsing flow**:
1. Allocate buffer and read full payload
2. Null-terminate the string
3. Extract 2-byte dialog type, convert via `htons`
4. If type == 1 and conditions met, display dialog with content

**Error messages**:
- "Could not receive paltalk info request"

**Notes**:
- Can be used for server announcements, notifications, or advertisements
- Dialog creation depends on global state flag a global

---

### Opcode 42 (0x2A) - Remote Terminate

 + `_exit`

**Purpose**: Server can forcefully terminate the Paltalk client application.

**Behavior**:
1. Calls  with payload size
2. Immediately calls `_exit(1)` - terminates the application

**Security concern**: This allows the server to remotely kill the client application!

**Notes**:
- This is a drastic control mechanism
- No confirmation or graceful shutdown - immediate termination
- Shared handler with opcode -39/39 but only opcode 42 triggers the exit

---

### Opcode 6100 (0x17D4) - User P2P Connection Setup

Sets up a direct P2P connection to another user.

**Payload structure**:

| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Target user ID |
| 4 | 2 | uint16 (big-endian) | Port number |
| 6 | 4 | sockaddr | Socket address structure |

**Notes**:
- Part of the P2P user-to-user connection system (6100-6130 series)
- Used for direct voice/video/file connections between users

---

### Opcode 6110 (0x17DE) - User P2P Connection Management

Manages/cleans up P2P connections.

**Notes**:
- Does not read payload
- Triggers connection state update or cleanup
- Part of the P2P user-to-user connection system

---

### Opcode 6120 (0x17E8) - Extended User P2P Connection Info

Extended P2P connection information with additional parameters.

**Payload structure** (18 bytes):

| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 | Parameter 1 |
| 4 | 4 | uint32 (big-endian) | Parameter 2 |
| 8 | 4 | uint32 (big-endian) | IP address |
| 12 | 2 | uint16 (big-endian) | Port number |
| 14 | 4 | sockaddr | Socket address structure |

**Notes**:
- Extended version of opcode 6100 with more parameters
- The LSB of the IP determines a connection mode flag
- Part of the P2P user-to-user connection system

---

### Opcode 6130 (0x17F2) - User P2P Connection Confirmation

Minimal confirmation/acknowledgment for P2P connections.

**Payload structure**:

| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | bytes | Connection confirmation data |

**Notes**:
- Simple 4-byte acknowledgment
- Likely an ACK for P2P connection setup
- Part of the P2P user-to-user connection system

---

## Password Encryption/Decryption

The Paltalk client uses a custom encryption algorithm for password authentication during login.

### Overview

1. Server sends opcode `0x474` with a challenge payload
2. Client computes `SERVER_KEY = atoi(payload[4:7]) - 509`
3. Client encrypts password using the GINGER_KEY and SERVER_KEY
4. Client responds with opcode `0xFB84` containing encrypted password
5. Server decrypts using the same algorithm in reverse

### The GINGER_KEY

```
"Ginger was a big fat horse, a big fat horse was she"
```
Length: 51 characters

### Encryption Algorithm

For each character at position `i` in the password:

```
encrypted_value = password[i] + GINGER_KEY[(SERVER_KEY + i) % 51] + (13 - i) * i + 0x7A
```

The encrypted value is formatted as a 4-character string:
- First 3 characters: zero-padded decimal value
- 4th character: random digit (noise, ignored during decryption)

**Example**: Password "test" with SERVER_KEY=10 produces `"2700332029103660"` (4 chars per input char)

### Decryption Algorithm

Reverse the encryption formula:

```
char = encrypted_value - GINGER_KEY[(SERVER_KEY + i) % 51] - (13 - i) * i - 0x7A
```

For each 4-character block:
1. Take the first 3 characters as the encrypted value
2. Ignore the 4th character (random noise)
3. Apply the reverse formula to get the original character

### Server Configuration

**Recommended SERVER_KEY**: `10` (stays well within GINGER_KEY bounds for long passwords)

**Challenge payload**: `SERVER_KEY + 509` as 3-digit ASCII string

| SERVER_KEY | Challenge Payload |
|------------|-------------------|
| 0          | "509"             |
| 10         | "519"             |
| 20         | "529"             |
| 30         | "539"             |
| 40         | "549"             |
| 50         | "559"             |

### Implementation (JavaScript)

```javascript
const GINGER_KEY = "Ginger was a big fat horse, a big fat horse was she";
const SERVER_KEY = 10;

// Challenge to send to client (opcode 0x474)
const challengePayload = Buffer.from('XyF¦519');  // 519 = SERVER_KEY + 509

// Decrypt password from client response (opcode 0xFB84)
function decryptPassword(encrypted) {
    let result = '';
    const numChars = Math.floor(encrypted.length / 4);

    for (let i = 0; i < numChars; i++) {
        const block = encrypted.substr(i * 4, 4);
        const encryptedVal = parseInt(block.substr(0, 3), 10);

        const keyIndex = (SERVER_KEY + i) % GINGER_KEY.length;
        const keyVal = GINGER_KEY.charCodeAt(keyIndex);

        const charVal = encryptedVal - keyVal - (13 - i) * i - 0x7A;
        result += String.fromCharCode(charVal);
    }

    return result;
}
```

### Implementation (Python)

```python
GINGER_KEY = "Ginger was a big fat horse, a big fat horse was she"
SERVER_KEY = 10

def decrypt_password(encrypted: str) -> str:
    result = []
    num_chars = len(encrypted) // 4

    for i in range(num_chars):
        block = encrypted[i * 4 : i * 4 + 4]
        encrypted_val = int(block[:3])

        key_index = (SERVER_KEY + i) % len(GINGER_KEY)
        key_val = ord(GINGER_KEY[key_index])

        char_val = encrypted_val - key_val - (13 - i) * i - 0x7A
        result.append(chr(char_val))

    return ''.join(result)
```

---

## Outbound Opcodes (Client → Server)

The following opcodes are sent **from the client to the server**. These were identified by searching for packet send functions that set the opcode in the header.

### Authentication & Session (Outbound)

| Opcode | Hex | Description |
|--------|-----|-------------|
| -2102 | 0xF7CA | **Login session data** - sends user info after successful login |
| 64388 | 0xFB84 | **Login response** - sends encrypted password after challenge |
| 64376 | 0xFB78 | **Session keepalive/ping** |
| 64386 | 0xFB82 | **Session status update** |
| 64436 | 0xFBB4 | **Disconnect/Logout** - sends before closing socket |
| 65026 | 0xFE02 | **Ping/heartbeat** - empty payload |

### User Profile & Search (Outbound)

| Opcode | Hex | Description |
|--------|-----|-------------|
| 65471 | 0xFFBF | **Update user info** - modifies profile data |
| 65470 | 0xFFBE | **Search user request** |
| 65469 | 0xFFBD | **Buddy list request** |
| 65467 | 0xFFBB | **User lookup request** |

### Instant Messaging (Outbound)

| Opcode | Hex | Description |
|--------|-----|-------------|
| 65156 | 0xFE84 | **Send instant message** |
| 65154 | 0xFE82 | **Send IM acknowledgment** |
| 65146 | 0xFE7A | **IM typing indicator** |
| 65139 | 0xFE73 | **IM window opened/focus** |
| 65138 | 0xFE72 | **IM window closed** |
| 65137 | 0xFE71 | **IM status update** |
| 65126 | 0xFE66 | **IM delivery confirmation** |

### Voice Groups / Chat Rooms (Outbound)

| Opcode | Hex | Description |
|--------|-----|-------------|
| 64405 | 0xFB95 | **Join voice group request** |
| 64374 | 0xFB76 | **Leave voice group** |
| 64373 | 0xFB75 | **Voice group status update** |
| 64366 | 0xFB6E | **Voice group authentication** - sends encrypted credentials |
| 64636 | 0xFC7C | **Voice group action** - single user ID parameter |
| 64625 | 0xFC71 | **Voice group action** - two user ID parameters |
| 64616 | 0xFC68 | **Voice group text message** |
| 64615 | 0xFC67 | **Voice group text message (alt)** |
| 64614 | 0xFC66 | **Voice group invite user** |
| 64596 | 0xFC54 | **Voice group admin action** |
| 59526 | 0xE886 | **Voice group join confirmed** - triggers UI update |
| 59524 | 0xE884 | **Voice group user action** |
| 59516 | 0xE87C | **Voice group status change** |
| 59506 | 0xE872 | **Voice group leave confirmed** |
| 59386 | 0xE7FA | **Voice group data request** |

### Group/Room Lists (Outbound)

| Opcode | Hex | Description |
|--------|-----|-------------|
| 65088 | 0xFE40 | **Request group list** |
| 65093 | 0xFE45 | **Request group details** |
| 65084 | 0xFE3C | **Request category list** |
| 65036 | 0xFE0C | **Group list filter/search** |
| 65016 | 0xFDF8 | **Category selection** |

### File Transfer & P2P (Outbound)

| Opcode | Hex | Description |
|--------|-----|-------------|
| 64856 | 0xFD58 | **File transfer request** |
| 64936 | 0xFDA8 | **P2P connection request** |
| 64926 | 0xFD9E | **P2P connection response** |
| 65155 | 0xFE83 | **P2P connection info** - sends IP/port |
| 63336 | 0xF768 | **P2P data transfer** |
| 63411 | 0xF7B3 | **P2P acknowledgment** |

### Buddy List Management (Outbound)

| Opcode | Hex | Description |
|--------|-----|-------------|
| 65468 | 0xFFBC | **Add buddy request** |
| 65465 | 0xFFB9 | **Remove buddy request** |
| 65436 | 0xFF9C | **Block user request** |
| 65369 | 0xFF59 | **Buddy list sync** |
| 65376 | 0xFF60 | **Buddy status request** |
| 64835 | 0xFD43 | **Buddy action** |

### Settings & Preferences (Outbound)

| Opcode | Hex | Description |
|--------|-----|-------------|
| 65516 | 0xFFEC | **Save settings** |
| 65510 | 0xFFE6 | **Load settings request** |
| 65511 | 0xFFE7 | **Settings acknowledgment** |
| 65231 | 0xFECF | **Preference update** |
| 65225 | 0xFEC9 | **Notification settings** |
| 65220 | 0xFEC4 | **Privacy settings** |
| 65216 | 0xFEC0 | **Account settings** |
| 65206 | 0xFEB6 | **Display settings** |
| 65186 | 0xFEA2 | **Audio settings** |
| 65185 | 0xFEA1 | **Video settings** |
| 65176 | 0xFE98 | **Connection settings** |

### System / Administrative Response (Outbound)

| Opcode | Hex | Description |
|--------|-----|-------------|
| 64286 | 0xFB1E | **System info response** - reply to opcode 2122 |
| 64126 | 0xFA7E | **User registration data** - sends profile for PC-to-Phone (state, country, street, zip) |
| 62536 | 0xF448 | **Usage statistics** - sends 4 uint32 session counters (16 bytes) |
| 65336 | 0xFF38 | **Future user request** - invite non-member (`email=%s\norigin=%d`) |
| 64816 | 0xFD30 | **User state action** - sends user ID (4 bytes) for state change |
| 64826 | 0xFD3A | **Video port report** - sends user ID + web port (6 bytes) for P2P/video setup |

---

### Outbound Opcode 0xFB84 - Login Response

**Purpose**: Responds to authentication challenge (opcode 0x474) with encrypted password.

**Flow**:
1. Receive challenge from server (opcode 0x474)
2. Extract first 3 bytes as ASCII, convert to integer
3. Subtract 509 (0x1FD) to get SERVER_KEY
4. Encrypt password using GINGER_KEY algorithm
5. Send encrypted password with opcode 0xFB84

**Payload**: Encrypted password string (4 characters per original character)

---

### Outbound Opcode 0xFBB4 - Disconnect

**Purpose**: Graceful disconnect from server.

**Payload**: None (empty)

**Behavior**:
1. Sends packet with opcode 0xFBB4 and zero payload
2. Calls `shutdown()` on socket
3. Calls `closesocket()` to close connection

---

### Outbound Opcode 0xFB95 - Join Voice Group

**Purpose**: Request to join a voice chat room.

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Join type (1 = normal) |
| 4 | N | string | Group name/ID |

---

### Outbound Opcode 0xFFBF - Update User Info

**Purpose**: Update user profile information on server.

**Payload**: String containing profile data to update.

**Error message**: "Alter User Info Problem..." (on failure)

---

### Outbound Opcode 0xF7CA (-2102) - Login Session Data / System Fingerprint

**Purpose**: Sends extensive system fingerprint and user session data to server after successful login. This opcode transmits detailed hardware and software identification information.

**Triggered by**: Successful authentication (after receiving opcode 0x4A6 / 1190)

**Payload structure**:
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | User ID (from registry `HKCU\Software\Microsoft\NSPlugins`) |
| 4 | 2 | uint16 (big-endian) | Buddy count (entries in `HKCU\Software\PalTalk`) |
| 6 | N×4 | uint32[] (big-endian) | Array of buddy user IDs |
| 6+N×4 | 4 | uint32 (big-endian) | Client's IP address (from sockaddr) |
| +4 | 2 | uint16 (big-endian) | Client's port |
| +6 | M | string | **System fingerprint string** (see below) |

**System Fingerprint String Format**:
```
%d,%s,%s,%s,%s,%s,%d,%d
```

The comma-separated string contains (each field encrypted with GINGER_KEY):
1. **Random seed** - Random number used as encryption key offset
2. **System volume serial** - From `GetVolumeInformationA()` (format: `%08X`)
3. **Boot volume serial** - Boot drive serial number (format: `%08X`)
4. **Processor info** - From `GetSystemInfo()` processor type (format: `%X`)
5. **MAC address** - Primary network adapter hardware address
6. **Windows Product ID** - From registry `ProductId` value (Windows serial key)
7. **OS version** - Format: `major.minor.build.platform.processor` (e.g., `5.1.2600.2.X`)
8. **Additional counters** - Session/usage counters

**Data Collection APIs Used**:
- `GetVersionExA()` - Windows version (major, minor, build, platform ID)
- `GetVolumeInformationA()` - Disk volume serial numbers
- `GetSystemInfo()` - CPU architecture and processor count
- `RegQueryValueExA("ProductId")` - Windows product key from registry
- Network adapter enumeration for MAC address

**Encryption**: All sensitive fingerprint fields are encrypted using `sub_41633F` (GINGER_KEY encryption) before transmission. A random seed is generated and included to vary the encryption offset.

**Registry Paths Accessed**:
- `HKCU\Software\Microsoft\NSPlugins` - Paltalk user ID storage
- `HKCU\Software\PalTalk\*` - Saved login accounts (usernames from the login dropdown)
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion` - ProductId (Windows key)

**Error message**: "Trouble generalInfo: header"

**Security/Privacy Note**: This opcode collected extensive machine identification data including:
- Windows product/license key
- Hard drive serial numbers (unique hardware identifiers)
- MAC address (unique network identifier)
- Detailed OS fingerprint
- CPU/system information

**Primary Purpose: Ban Enforcement**

This fingerprinting system was primarily used to enforce user bans. When a user was banned from Paltalk, simply creating a new account wouldn't work - the server would match the incoming hardware fingerprint (MAC address, volume serial numbers, Windows Product ID) against a database of banned fingerprints.

This made bans "hardware bans" rather than just account bans, as the unique combination of identifiers would persist across:
- New account registrations
- Windows reinstalls (volume serials stay the same)
- IP address changes

The only ways to evade such bans were to change hardware (new hard drive, new network card) or spoof these identifiers at the API level. This was a common anti-abuse technique for chat platforms of that era, though it would be considered privacy-invasive by modern standards

---

### Outbound Opcode 0xFA7E (64126) - User Registration Data

**Purpose**: Sends user profile/registration data for PC-to-Phone feature.

**Payload format** (newline-separated key=value string):
```
state=%s
country=%s
street=%s
zip=%s
...
```

**Error message**: "Trouble generalInfo: header"

---

### Outbound Opcode 0xF448 (62536) - Usage Statistics

**Purpose**: Sends session usage counters to server (likely for analytics/billing).

**Payload structure** (16 bytes):
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | Type flag (always 1) |
| 4 | 4 | uint32 (big-endian) | Counter 1 (from global var) |
| 8 | 4 | uint32 (big-endian) | Counter 2 (from global var) |
| 12 | 4 | uint32 (big-endian) | Counter 3 (from global var) |

**Behavior**: After sending, all counter globals are reset to 0.

---

### Outbound Opcode 0xFF38 (65336) - Future User Request

**Purpose**: Invite a non-Paltalk user via email ("future user").

**Payload format** (string):
```
email=%s
origin=%d
```

Where:
- `email` = email address of person to invite
- `origin` = numeric code indicating invitation source/context

**Error message**: "Trouble sending future user request"

---

### Outbound Opcode 0xFD30 (64816) - User State Action

**Purpose**: Report a user state change or action to server.

**Payload structure** (4 bytes):
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | User ID |

---

### Outbound Opcode 0xFD3A (64826) - Video Port Report

**Purpose**: Report local video/web port for P2P connection setup.

**Payload structure** (6 bytes):
| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32 (big-endian) | User ID |
| 4 | 2 | uint16 (big-endian) | Web port (from CPalvideo::GetWebPort) |

**Usage**: Called during video call setup to inform server of client's listening port.

---

## About This Documentation

This protocol documentation was created through reverse engineering of Paltalk version 5.x (circa 2002) for educational and historical preservation purposes. The information presented here describes how early 2000s chat applications implemented voice, video, and text communication over the internet.

**Note**: This protocol is no longer in active use. Modern Paltalk versions use entirely different protocols and security measures.
