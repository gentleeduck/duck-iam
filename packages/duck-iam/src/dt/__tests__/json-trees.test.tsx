// @vitest-environment jsdom
import { cleanup, render } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { JsonTree } from '../components/json-tree'
import { IamV2Json } from '../v2/components/json-view'
import { press } from './dom'

const VERSIONS = [
  { name: 'v1', Tree: JsonTree },
  { name: 'v2', Tree: IamV2Json },
] as const

afterEach(cleanup)

describe.each(VERSIONS)('the JSON tree, $name', ({ Tree }) => {
  it('writes out every kind of value', () => {
    const { container } = render(
      <Tree data={{ gone: undefined, list: [], n: 1.5, no: false, nothing: null, s: 'x' }} />,
    )
    for (const text of ['gone:undefined', 'n:1.5', 'no:false', 'nothing:null', 's:"x"']) {
      expect(container.textContent, text).toContain(text)
    }
  })

  it('opens one level at a time, and closes again', () => {
    const { container } = render(<Tree data={{ rule: { ids: ['a', 'b'] } }} label="root" />)
    expect(container.textContent).not.toContain('ids')
    press(/^rule:/)
    press(/^ids:/)
    expect(container.textContent).toContain('1:"b"')
    press(/^root:/)
    expect(container.textContent).not.toContain('rule')
  })

  it('renders a cycle and a BigInt, which JSON cannot hold', () => {
    const loop: Record<string, unknown> = { big: 10n }
    loop.self = loop
    const { container } = render(<Tree data={loop} />)
    press(/^self:/)
    expect(container.textContent).toContain('self:')
    expect(container.textContent).toContain('big:')
  })
})
