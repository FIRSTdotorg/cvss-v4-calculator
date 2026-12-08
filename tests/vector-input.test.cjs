// Copyright FIRST, Red Hat, and contributors
// SPDX-License-Identifier: BSD-2-Clause

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

function calculator() {
    let options;
    const errors = [];
    const context = vm.createContext({
        console: { log: message => errors.push(message) },
        Vue: { createApp(value) { options = value; return { mount() {} }; } },
    });
    for (const file of ['metrics.js', 'cvss_config.js', 'cvss_details.js',
        'max_composed.js', 'max_severity.js', 'cvss_lookup.js', 'cvss_score.js', 'app.js']) {
        vm.runInContext(fs.readFileSync(path.join(__dirname, '..', file), 'utf8'), context);
    }
    const instance = Object.assign(options.data(), options.methods);
    instance.resetSelected();
    return { instance, errors, computed: options.computed };
}

const base = 'CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:P/VC:H/VI:L/VA:N/SC:L/SI:H/SA:N';
const fields = base.split('/');

for (let count = 0; count < 11; count++) {
    test(`reject a vector ending after ${count} of 11 base metrics`, () => {
        const { instance, errors } = calculator();
        const defaults = { ...instance.cvssSelected };
        instance.setButtonsToVector('#' + fields.slice(0, count + 1).join('/'));
        assert.ok(errors.some(message => message.includes('missing mandatory metrics')));
        assert.deepEqual({ ...instance.cvssSelected }, defaults);
        assert.equal(instance.macroVector, null);
    });
}

for (const suffix of ['', '/E:U', '/CR:L/MAV:P', '/S:P/U:Red']) {
    test(`accept a complete base vector with suffix ${suffix || '(none)'}`, () => {
        const { instance, errors, computed } = calculator();
        const vector = base + suffix;
        instance.setButtonsToVector('#' + vector);
        assert.deepEqual(errors, []);
        assert.equal(computed.vector.call(instance), vector);
        assert.ok(Number.isFinite(computed.score.call(instance)));
    });
}

for (const vector of [
    base.replace('/VA:N', ''),
    base.replace('/SA:N', '') + '/E:U',
    base.replace('AV:A', 'AV:F'),
    base + '/E:U/E:A',
    base.replace('AV:A/AC:H', 'AC:H/AV:A'),
]) {
    test(`continue rejecting invalid vector ${vector}`, () => {
        const { instance, errors } = calculator();
        instance.setButtonsToVector('#' + vector);
        assert.ok(errors.some(message => message.startsWith('Error invalid vector')));
        assert.equal(instance.macroVector, null);
    });
}
