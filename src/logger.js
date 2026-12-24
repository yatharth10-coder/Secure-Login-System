'use strict';
const winston = require('winston');
function makeLogger(silent=false){
  return winston.createLogger({silent, level:'info',format:winston.format.combine(winston.format.timestamp(),winston.format.json()),transports:[new winston.transports.Console()]});
}
module.exports={makeLogger};
