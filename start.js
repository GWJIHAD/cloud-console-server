// start.js — boots server.js and adds the owner unban route (unban.js).
'use strict';

const Module = require('module');
const origLoad = Module._load;

Module._load = function (request, parent, isMain) {
  const result = origLoad.apply(this, arguments);
  if (request === './ads' && parent && /server\.js$/.test(parent.filename || '')) {
    return function mountAdsWithUnban(app, opts) {
      require('./unban')(app, opts);
      result(app, opts);
    };
  }
  return result;
};

require('./server.js');
