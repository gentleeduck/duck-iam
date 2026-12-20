// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine/engine'
import type { IamIDevtoolsEngine } from '../lib/types'
import { IamDecisionInspector } from '../panels/decision'
import { IamDecisionInspectorV2 } from '../v2/panels/decision'
import { press, type } from './dom'

const VERSIONS = [
  { name: 'v1', Panel: IamDecisionInspector, running: 'running' },
  { name: 'v2', Panel: IamDecisionInspectorV2, running: 'evaluating' },
] as const

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

/** An engine where a post may be updated by whoever its `ownerId` names. */
function ownerEngine(): IamIDevtoolsEngine {
  const adapter = new IamMemoryAdapter<string, string>({
    policies: [
      {
        algorithm: 'deny-overrides',
        id: 'own-posts',
        name: 'Own posts',
        rules: [
          {
            actions: ['update'],
            conditions: { all: [{ field: 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' }] },
            effect: 'allow',
            id: 'owner',
            priority: 1,
            resources: ['post'],
          },
        ],
      },
    ],
  })
  return new IamEngine({ adapter, cacheTTL: 0, mode: 'development' })
}

describe.each(VERSIONS)('the Decision panel, $name', ({ Panel, running }) => {
  it('hands everything in the form to explain(), the scope as its own argument', async () => {
    const engine = ownerEngine()
    const explain = vi.spyOn(engine, 'explain')
    render(<Panel engine={engine} />)
    type('subject id', 'alice')
    type('action', 'update')
    type('scope', 'org-1')
    type('resource type', 'post')
    type('resource id', 'p1')
    type('resource.attributes (JSON)', '{"ownerId":"alice"}')
    type('environment (JSON)', '{"ip":"::1"}')
    press('evaluate')
    await screen.findByText(/^allowed$/i)
    expect(explain.mock.calls).toEqual([
      ['alice', 'update', { attributes: { ownerId: 'alice' }, id: 'p1', type: 'post' }, { ip: '::1' }, 'org-1'],
    ])
  })

  it('leaves out what was left empty', async () => {
    const engine = ownerEngine()
    const explain = vi.spyOn(engine, 'explain')
    render(<Panel defaults={{ action: 'update', resourceType: 'post', subjectId: 'alice' }} engine={engine} />)
    type('resource.attributes (JSON)', ' ')
    type('environment (JSON)', '')
    press('evaluate')
    await screen.findByText(/^denied$/i)
    expect(explain.mock.calls).toEqual([
      ['alice', 'update', { attributes: {}, id: undefined, type: 'post' }, {}, undefined],
    ])
  })

  it('shows what a condition expected and what it got', async () => {
    const { container } = render(
      <Panel
        defaults={{
          action: 'update',
          attributesJson: '{"ownerId":"bob"}',
          resourceType: 'post',
          subjectId: 'alice',
        }}
        engine={ownerEngine()}
      />,
    )
    press('evaluate')
    await screen.findByText(/^denied$/i)
    // The rule did not match, so it starts closed.
    expect(container.textContent).not.toContain('resource.attributes.ownerId')
    press(/owner.*cond/)
    expect(screen.getByText('resource.attributes.ownerId')).toBeTruthy()
    expect(screen.getByText('"bob"')).toBeTruthy()
  })

  it('keeps the request beside its verdict while you type the next one', async () => {
    const { container } = render(
      <Panel
        defaults={{
          action: 'update',
          attributesJson: '{"ownerId":"alice"}',
          resourceType: 'post',
          subjectId: 'alice',
        }}
        engine={ownerEngine()}
      />,
    )
    press('evaluate')
    await screen.findByText(/^allowed$/i)
    const head = /allow\s*update\s*on\s*post\s*subject:? alice/
    expect(container.textContent).toMatch(head)
    type('subject id', 'bob')
    type('action', 'delete')
    type('resource type', 'invoice')
    expect(container.textContent).toMatch(head)
  })

  it('shows two conditions on one field as two', async () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})
    const tagged = (value: string) => ({ field: 'resource.attributes.tags', operator: 'contains' as const, value })
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter<string, string>({
        policies: [
          {
            algorithm: 'deny-overrides',
            id: 'tagged-posts',
            name: 'Tagged posts',
            rules: [
              {
                actions: ['update'],
                conditions: {
                  all: [tagged('new'), tagged('open'), { any: [tagged('mine')] }, { any: [tagged('shared')] }],
                },
                effect: 'allow',
                id: 'tagged',
                priority: 1,
                resources: ['post'],
              },
            ],
          },
        ],
      }),
      cacheTTL: 0,
      mode: 'development',
    })
    render(<Panel defaults={{ action: 'update', resourceType: 'post', subjectId: 'alice' }} engine={engine} />)
    press('evaluate')
    await screen.findByText(/^denied$/i)
    press(/tagged.*cond/)
    for (const tag of ['new', 'open', 'mine', 'shared']) expect(screen.getByText(`"${tag}"`)).toBeTruthy()
    // React reports siblings that share a key here.
    expect(error.mock.calls).toEqual([])
  })

  it.each([
    ['resource.attributes (JSON)', '{', /^attributes JSON: /],
    ['resource.attributes (JSON)', '[1, 2]', /^attributes JSON: expected an object of scalar values$/],
    ['environment (JSON)', '{', /^environment JSON: /],
    ['environment (JSON)', '[]', /^environment JSON: expected an object$/],
  ])('shows what is wrong with %s = %s and does not ask the engine', async (label, value, message) => {
    const engine = ownerEngine()
    const explain = vi.spyOn(engine, 'explain')
    render(<Panel engine={engine} />)
    type(label, value)
    press('evaluate')
    expect((await screen.findByRole('alert')).textContent).toMatch(message)
    expect(explain).not.toHaveBeenCalled()
  })

  it('shows why the engine refused the request, until one works', async () => {
    render(<Panel defaults={{ action: 'update', resourceType: 'post' }} engine={ownerEngine()} />)
    press('evaluate')
    expect((await screen.findByRole('alert')).textContent).toContain('IAM_')
    type('subject id', 'alice')
    press('evaluate')
    await screen.findByText(/^denied$/i)
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('runs one evaluation at a time', () => {
    const engine = ownerEngine()
    vi.spyOn(engine, 'explain').mockReturnValue(new Promise(() => {}))
    render(<Panel engine={engine} />)
    press('evaluate')
    expect(screen.getByRole('button', { name: running })).toHaveProperty('disabled', true)
  })
})

describe('the Decision panel, v2 only', () => {
  it('evaluates on Cmd+Enter and Ctrl+Enter, and leaves a plain Enter to the JSON box', () => {
    const engine = ownerEngine()
    const explain = vi.spyOn(engine, 'explain').mockReturnValue(new Promise(() => {}))
    render(<IamDecisionInspectorV2 engine={engine} />)
    const box = screen.getByLabelText('environment (JSON)')
    expect(fireEvent.keyDown(box, { key: 'Enter' })).toBe(true)
    expect(explain).not.toHaveBeenCalled()
    expect(fireEvent.keyDown(box, { key: 'Enter', metaKey: true })).toBe(false)
    expect(explain).toHaveBeenCalledTimes(1)
    // Still running, so the second one is ignored.
    fireEvent.keyDown(box, { ctrlKey: true, key: 'Enter' })
    expect(explain).toHaveBeenCalledTimes(1)
  })
})
