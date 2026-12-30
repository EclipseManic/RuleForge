export const exampleRule = `title: Failed Windows logon
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  condition: selection
`;

export const exampleEvents = [
  { EventID: 4625, Computer: 'WS-01', expected: 'matched' },
  { EventID: 4624, Computer: 'WS-01', expected: 'no_match' },
];
