const process = require('process');
const utils = require('../utils');
const { BAD_DATA } = require('../errorCodes');

const extract = async (armor) => {
  const [privateKey] = await utils.loadKey('/dev/stdin');

  try {
    const pubKey = privateKey.toPublic();
    if (!armor) {
      process.stdout.write(pubKey.write());
      return;
    }
    process.stdout.write(pubKey.armor());
  } catch (e) {
    utils.logError(e);
    return process.exit(BAD_DATA);
  }
};

module.exports = extract;
