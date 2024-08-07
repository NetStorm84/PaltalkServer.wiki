Below are some of the Paltalk protocol commands, contribute by documenting each one and their required payload.

## LOGIN_NOT_COMPLETE
Packet: `-160`

## ROOM_MEDIA_SERVER
* Packet: `0x013B`
* Description: This is the packet sent by the server, giving details of the server used for audio.
* Packet Data:
  * Room ID (4 bytes)
  * Media Server IP address (4 bytes)
  * Media Server Port (2 bytes)

## CLIENT_HELLO
Packet: `-100`

## HELLO
Packet: `-117`

## GET_UIN
Packet: `-1131`

## UIN_RESPONSE
Packet: `0x046B`

## LYMERICK
Packet: `-1130`

## REDIRECT
Packet: `-1143`

## SERVER_KEY
Packet: `0x0474`

## LOGIN
Packet: `-1148`

## USER_DATA
Packet: `0x019A`

## BUDDY_LIST
Packet: `0x0043`

## LOOKAHEAD
Packet: `0x0064`

## STATUS_CHANGE
Packet: `0x0190`

## WM_MESSAGE
Packet: `0x02B2`

## ANNOUNCEMENT
Packet: `-39`

## IM_IN
Packet: `0x0014`

## ROOM_JOIN
Packet: `-310`

## VERSIONS
Packet: `-2102`

## LOGIN_UNKNOWN
Packet: `0x04A6`

## BLOCKED_BUDDIES
Packet: `0x01FE`

## ROOM_CATEGORIES
Packet: `0x019D`

## ROOMS
Packet: `0x019E`

## IM_OUT
Packet: `-20`

## ROOM_JOINED
Packet: `0x0136`

## AWAY_MODE
Packet: `-600`

## ONLINE_MODE
Packet: `-610`

## ROOM_MESSAGE_OUT
Packet: `-350`

## SEARCH_RESPONSE
Packet: `0x0045`

## USER_SEARCH
Packet: `-69`

## ADD_PAL
Packet: `-67`

## REFRESH_CATEGORIES
Packet: `-330`

## ALERT_ADMIN
Packet: `-305`

## EMAIL_INVITE
Packet: `-200`

## BLOCK_BUDDY
Packet: `-500`

## INVITE_OUT
Packet: `-360`

## INVITE_IN
Packet: `0x0168`