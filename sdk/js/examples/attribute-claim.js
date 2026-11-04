// A protocol mapper copying a user attribute into a claim: each use names the `attribute` and
// the `claim`, and the installation's `prefix` starts every value. The same as the Rust example
// `attribute_claim`.

const ATTRIBUTE = 'attribute';
const CLAIM = 'claim';

/** The value of the setting `name` among a use's settings, a list of `[name, value]` pairs. */
const setting = (settings, name) => settings.find(([key]) => key === name)?.[1];

export const plugin = {
  describe() {
    return {
      name: 'attribute-claim',
      version: '1.0.0',
      points: ['protocol-mapper'],
      installationSchema: JSON.stringify({
        type: 'object',
        properties: { prefix: { type: 'string' } },
        additionalProperties: false,
      }),
      usageSchema: JSON.stringify({
        type: 'object',
        properties: { [ATTRIBUTE]: { type: 'string' }, [CLAIM]: { type: 'string' } },
        required: [ATTRIBUTE, CLAIM],
        additionalProperties: false,
      }),
      hosts: [],
    };
  },
};

export const protocolMapper = {
  mapClaims(mapping) {
    const { prefix = '' } = JSON.parse(mapping.installation);
    const subject = JSON.parse(mapping.subject);
    const attribute = setting(mapping.settings, ATTRIBUTE);
    const claim = setting(mapping.settings, CLAIM);
    if (attribute === undefined || claim === undefined) {
      throw { tag: 'invalid', val: 'the mapper names no attribute or claim' };
    }
    const value = subject.user.attributes?.[attribute]?.[0];
    if (value === undefined) {
      return mapping.token;
    }
    const claims = { ...JSON.parse(mapping.token.claims), [claim]: `${prefix}${value}` };
    return { ...mapping.token, claims: JSON.stringify(claims) };
  },
};
