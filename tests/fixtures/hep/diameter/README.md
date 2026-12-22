# Diameter HEP golden vectors

`*.hex` are Diameter messages built by the builders in
`src/hep/diameter_tests.rs` (the test `fixture_vectors_are_the_builders_bytes`
keeps them equal). Every value is a placeholder: `example.org` hosts, RFC 5737
addresses, identities from the 3GPP test range (MCC 001, MNC 01), and fixed
filler octets for the AKA vector.

`*.heplify.json` are the type 0x38 documents heplify's Diameter decoder
(`src/decoder/diameter.go`, sipcapture/heplify commit
`439d1820bf6da3b6dac13183f4bd8ed5fd5fe129`) produces for those bytes. They
were made by a small program built against that commit, which reads each
`.hex` file, hex-decodes it, passes it to `decoder.ParseDiameterMessages`,
and writes the one message's `JSON` field next to it. The output is
unedited.

`documents_match_heplify` compares siphon's documents with these.
