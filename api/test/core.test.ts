import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { compareFindingPriority, computeDueAt } from '../src/services/priority.js'
import {
  cycloneDxSchema,
  matchesPrivatePattern,
  parseCycloneDx,
  parsePurl,
} from '../src/services/sbom/cyclonedx.js'
import { calculateCvssV3Score, severityFromScore } from '../src/services/sources/cvss.js'
import { extractFixedVersion, resolveCanonicalId } from '../src/services/sources/osv.js'

describe('CycloneDX & PURL', () => {
  it('normaliza PURLs de diferentes ecossistemas', () => {
    assert.deepEqual(parsePurl('pkg:npm/lodash@4.17.20'), {
      purl: 'pkg:npm/lodash@4.17.20',
      ecosystem: 'npm',
      name: 'lodash',
      version: '4.17.20',
    })
    assert.deepEqual(parsePurl('pkg:pypi/Django_Rest_Framework@3.14.0'), {
      purl: 'pkg:pypi/Django_Rest_Framework@3.14.0',
      ecosystem: 'PyPI',
      name: 'django-rest-framework',
      version: '3.14.0',
    })
    assert.deepEqual(parsePurl('pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1'), {
      purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
      ecosystem: 'Maven',
      name: 'org.apache.logging.log4j:log4j-core',
      version: '2.14.1',
    })
  })

  it('identifica diretas, transitivas, introducedBy e isDev', () => {
    const bom = cycloneDxSchema.parse({
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      metadata: { component: { type: 'application', 'bom-ref': 'root', name: 'my-app' } },
      components: [
        {
          type: 'library',
          'bom-ref': 'express',
          name: 'express',
          version: '4.18.2',
          purl: 'pkg:npm/express@4.18.2',
          properties: [{ name: 'aquasecurity:trivy:FilePath', value: 'package-lock.json' }],
        },
        {
          type: 'library',
          'bom-ref': 'qs',
          name: 'qs',
          version: '6.11.0',
          purl: 'pkg:npm/qs@6.11.0',
          properties: [{ name: 'aquasecurity:trivy:FilePath', value: 'package-lock.json' }],
        },
        {
          type: 'library',
          'bom-ref': 'vitest',
          name: 'vitest',
          version: '1.0.0',
          purl: 'pkg:npm/vitest@1.0.0',
          scope: 'optional',
          properties: [{ name: 'aquasecurity:trivy:Dev', value: 'true' }],
        },
      ],
      dependencies: [
        { ref: 'root', dependsOn: ['express', 'vitest'] },
        { ref: 'express', dependsOn: ['qs'] },
      ],
    })

    const parsed = parseCycloneDx(bom)
    assert.equal(parsed.length, 3)

    const express = parsed.find((c) => c.name === 'express')!
    const qs = parsed.find((c) => c.name === 'qs')!
    const vitest = parsed.find((c) => c.name === 'vitest')!

    assert.equal(express.isDirect, true)
    assert.equal(express.isDev, false)
    assert.equal(express.introducedBy, null)

    assert.equal(qs.isDirect, false)
    assert.equal(qs.introducedBy, 'express')

    assert.equal(vitest.isDirect, true)
    assert.equal(vitest.isDev, true)
  })

  it('filtra padrões de pacotes privados', () => {
    const patterns = ['@cliente-banco/*', 'Empresa.*']
    assert.equal(matchesPrivatePattern('@cliente-banco/auth', patterns), true)
    assert.equal(matchesPrivatePattern('Empresa.Core', patterns), true)
    assert.equal(matchesPrivatePattern('lodash', patterns), false)
  })
})

describe('CVSS, Canonical ID e Priorização', () => {
  it('calcula score CVSS v3.1 conhecido (Log4Shell = 10.0)', () => {
    const score = calculateCvssV3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H')
    assert.equal(score, 10.0)
    assert.equal(severityFromScore(score), 'critical')
  })

  it('resolve ID canônico priorizando CVE sobre GHSA', () => {
    const res = resolveCanonicalId('GHSA-jfh8-c2jp-5v3q', ['CVE-2021-44228', 'PYSEC-2021-1'])
    assert.equal(res.canonicalId, 'CVE-2021-44228')
    assert.deepEqual(res.cves, ['CVE-2021-44228'])
  })

  it('escolhe fixedVersion compatível com a branch instalada em múltiplas ranges (ex.: axios 1.18.1 -> 1.20.0)', () => {
    const vuln = {
      id: 'GHSA-x97p-jq2g-jp4f',
      modified: '2026-09-01T00:00:00Z',
      affected: [
        {
          package: { ecosystem: 'npm', name: 'axios' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0.28.0' }, { fixed: '0.34.0' }] }],
        },
        {
          package: { ecosystem: 'npm', name: 'axios' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '1.15.1' }, { fixed: '1.20.0' }] }],
        },
      ],
    }
    assert.equal(extractFixedVersion(vuln, 'npm', 'axios', '1.18.1'), '1.20.0')
    assert.equal(extractFixedVersion(vuln, 'npm', 'axios', '0.30.0'), '0.34.0')
  })

  it('ordena fila: KEV > EPSS>=0.10 prod crítica/alta > prod > dev', () => {
    const list = [
      { id: 'dev-crit', inKev: false, severity: 'critical' as const, epss: 0.9, isDev: true },
      { id: 'prod-high-low-epss', inKev: false, severity: 'high' as const, epss: 0.02, isDev: false },
      { id: 'prod-high-hot-epss', inKev: false, severity: 'high' as const, epss: 0.35, isDev: false },
      { id: 'kev-med', inKev: true, severity: 'medium' as const, epss: 0.05, isDev: false },
    ]
    list.sort(compareFindingPriority)
    assert.deepEqual(
      list.map((x) => x.id),
      ['kev-med', 'prod-high-hot-epss', 'prod-high-low-epss', 'dev-crit'],
    )
  })

  it('calcula SLA corretamente (KEV=7d, critical=15d, dev=null)', () => {
    const base = new Date('2026-01-01T00:00:00Z')
    const kevDue = computeDueAt(base, { inKev: true, severity: 'medium', isDev: false })
    assert.equal(kevDue?.toISOString(), '2026-01-08T00:00:00.000Z')

    const devDue = computeDueAt(base, { inKev: true, severity: 'critical', isDev: true })
    assert.equal(devDue, null)
  })
})
