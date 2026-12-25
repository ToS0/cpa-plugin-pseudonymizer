package detect

// AddressTagSep is the byte between an address pseudonym and its tag when
// the plugin renders addresses with tags (address_tags, see
// pseudo.Generator.WithAddressTags): the address, the separator and
// AddressTagHex lower-case hex digits, for a network in front of the prefix
// length. It is spelled here so that the mapping table, which depends on
// this package only, can tell a tagged row and the address part of one.
const AddressTagSep = '~'

// AddressTagHex is the number of lower-case hex digits of a tag.
const AddressTagHex = 4
