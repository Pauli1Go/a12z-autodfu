# v3 protocol constants

- PD header revision field: PD 2.0 (`01b`)
- Source power role: Source
- Data role: DFP
- Source_Capabilities message type: 1
- Request data message type: 2
- GoodCRC control type: 1
- Accept control type: 3
- Reject control type: 4
- PS_RDY control type: 6
- One source PDO:
  - Fixed Supply
  - USB communications capable = 1
  - Voltage = 5000 mV / 50 mV = 100
  - Max current = 500 mA / 10 mA = 50
  - Raw PDO: `0x04019032`
- First Source_Capabilities header at MessageID 0: `0x1161`
- CRC32 for header 0x1161 + PDO 0x04019032: `0x96ADBEEC`

BMC timing:
- logical data rate: ~300 kbit/s
- half-UI transition grid: 600 kHz
- TX PIO slot: ~1.667 us
