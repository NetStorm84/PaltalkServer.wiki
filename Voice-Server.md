When we join a voice capable room, we connect to the voice server.

We first submit the UID of the room and the UID of the user. When we begin talking we transmit the below RTP data.

## RTP Header Format

An RTP header consists of several fields, each crucial for the protocol's operation and efficiency. Here's what each part of the header represents:

### 1. Version (V)
- **Bits:** 2
- **Description:** Indicates the version of the RTP. The most common version is 2.
- **Example:** `10` (binary) → 2 (decimal)

### 2. Padding (P)
- **Bits:** 1
- **Description:** If set, the packet contains one or more additional padding bytes at the end which are not part of the payload.
- **Example:** `0` → No padding used

### 3. Extension (X)
- **Bits:** 1
- **Description:** If set, the fixed header is followed by exactly one header extension.
- **Example:** `0` → No header extension used

### 4. CSRC Count (CC)
- **Bits:** 4
- **Description:** The number of CSRC (Contributing Source) identifiers that follow the fixed header.
- **Example:** `0000` (binary) → 0 CSRCs

### 5. Marker (M)
- **Bits:** 1
- **Description:** Used to mark significant events such as frame boundaries in the packet stream.
- **Example:** `0` → Not a marker

### 6. Payload Type (PT)
- **Bits:** 7
- **Description:** Indicates the format of the payload and determines its interpretation by the application. This is typically dynamic but can represent standardized payload formats.
- **Example:** `0000011` (binary) → 3 (Typically represents GSM in VoIP applications)

### 7. Sequence Number
- **Bits:** 16
- **Description:** Increments by one for each RTP data packet sent and is used by the receiver to detect packet loss and to restore packet sequence.
- **Example:** `0x369c` → 13980 (decimal)

### 8. Timestamp
- **Bits:** 32
- **Description:** Reflects the sampling instant of the first byte in the RTP data packet. Used to synchronize and control playback.
- **Example:** `0xee2e9bc9` → 4000136137 (decimal)

### 9. Synchronization Source Identifier (SSRC)
- **Bits:** 32
- **Description:** Uniquely identifies the source of a stream within a session. Helps in managing different streams within the same RTP session. This happens to be the UID of the speaker
- **Example:** `0x000f4242` → 996930 (decimal)

## RTP Payload
- **Example:** `d5609258dbd2c0c92296232dcec09a939016d2e6c0da92b217965ec0ad24716b64d5648254da82c0eb2d866b8356a134e24f24db5aa0986b6e29548680aca5d2a9b2d4e48a14e2e2a0ed5baeb32352a0956b6e5aabeec0d7228548a9c280d7104e466bd3de81d0d18080ab5c8a3f229ca0cad2d0cada7ee0b73bd27b6566c0c8e48d98d242420f00`

The RTP payload carries the actual media data that is being transmitted, audio in this case.

- **Payload Data:** Following the RTP header, the payload data comprises the actual media content encoded according to the Payload Type specified in the header. This payload is then terminated using the SSRC (Users UID) in Network Byte Order








