// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine/engine'
import { IamDevtools } from '../iam-devtools-panel'
import { IamDevtoolsV2 } from '../v2/iam-devtools-v2'
import { press } from './dom'

const VERSIONS = [
  { dockKey: '_POSITION', min: 220, name: 'v1', prefix: '__GENTLEDUCK_IAM_DEVTOOLS_V1', Shell: IamDevtools, size: 500 },
  { dockKey: '_DOCK', min: 260, name: 'v2', prefix: '__GENTLEDUCK_IAM_DEVTOOLS_V2', Shell: IamDevtoolsV2, size: 520 },
] as const

const LAUNCHER = 'Open duck-iam devtools'

beforeEach(() => {
  window.innerHeight = 1000
  window.innerWidth = 2000
})
afterEach(() => {
  cleanup()
  window.localStorage.clear()
})

const engine = new IamEngine({ adapter: new IamMemoryAdapter(), cacheTTL: 0, mode: 'development' })
const edge = (): HTMLElement => screen.getByRole('separator', { name: 'Resize devtools panel' })
const sizeNow = (): number => Number(edge().getAttribute('aria-valuenow'))
const stored = (key: string): unknown => JSON.parse(window.localStorage.getItem(key) ?? 'null')

describe.each(VERSIONS)('the devtools shell, $name', ({ dockKey, min, prefix, Shell, size }) => {
  it('opens from the launcher and closes with its button or Escape', async () => {
    render(<Shell engine={engine} />)
    expect(screen.queryByRole('dialog')).toBeNull()
    press(LAUNCHER)
    expect(document.activeElement).toBe(screen.getByRole('dialog'))
    press('Close devtools')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())

    press(LAUNCHER)
    fireEvent.keyDown(document, { key: 'a' })
    expect(screen.getByRole('button', { name: LAUNCHER }).getAttribute('aria-expanded')).toBe('true')
    fireEvent.keyDown(document, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('walks around the window with the dock button and remembers everything', async () => {
    const first = render(<Shell engine={engine} />)
    press(LAUNCHER)
    for (const next of ['right', 'top', 'left', 'bottom', 'right']) {
      press(/^(Docked )?(bottom|right|top|left)/)
      expect(stored(`${prefix}${dockKey}`)).toBe(next)
    }
    expect(edge().getAttribute('aria-orientation')).toBe('vertical')
    fireEvent.keyDown(edge(), { key: 'End' })
    first.unmount()

    render(<Shell engine={engine} />)
    expect(screen.getByRole('dialog')).toBeTruthy()
    expect(edge().getAttribute('aria-orientation')).toBe('vertical')
    expect(sizeNow()).toBe(1800)
  })

  it.each([
    ['bottom', 900],
    ['top', 900],
    ['right', 1800],
    ['left', 1800],
  ] as const)('docked %s, Home makes it as small as it gets and End %ipx large', (position, max) => {
    render(<Shell engine={engine} initialIsOpen position={position} />)
    expect(sizeNow()).toBe(size)
    fireEvent.keyDown(edge(), { key: 'Home' })
    expect(sizeNow()).toBe(min)
    fireEvent.keyDown(edge(), { key: 'End' })
    expect(sizeNow()).toBe(max)
    expect(Number(edge().getAttribute('aria-valuemax'))).toBe(max)
    // Any other key is left to the page.
    expect(fireEvent.keyDown(edge(), { key: 'Enter' })).toBe(true)
  })

  it('follows the pointer while you drag its edge, and stops when you let go', () => {
    render(<Shell engine={engine} initialIsOpen />)
    const handle = edge()
    handle.setPointerCapture = () => {}
    handle.releasePointerCapture = () => {
      throw new Error('the capture was never taken')
    }
    fireEvent.pointerMove(handle, { clientY: 100 })
    expect(sizeNow()).toBe(size)
    fireEvent.pointerDown(handle, { clientY: 500 })
    fireEvent.pointerMove(handle, { clientY: 450 })
    expect(sizeNow()).toBe(size + 50)
    fireEvent.pointerMove(handle, { clientY: 5000 })
    expect(sizeNow()).toBe(min)
    fireEvent.pointerUp(handle, { clientY: 450 })
    fireEvent.pointerMove(handle, { clientY: 400 })
    expect(sizeNow()).toBe(min)
  })

  it('starts as usual when what was stored cannot be used', () => {
    window.localStorage.setItem(`${prefix}_OPEN`, '"yes"')
    window.localStorage.setItem(`${prefix}_SIZE`, '-5')
    window.localStorage.setItem(`${prefix}${dockKey}`, '{')
    render(<Shell engine={engine} initialIsOpen />)
    expect(sizeNow()).toBe(size)
    expect(edge().getAttribute('aria-orientation')).toBe('horizontal')
  })

  it('keeps two devtools on a page apart by their prefix', () => {
    render(<Shell engine={engine} initialIsOpen storagePrefix="OTHER" />)
    expect(stored('OTHER_OPEN')).toBe(true)
    expect(stored(`${prefix}_OPEN`)).toBeNull()
  })

  it.each([{ hideButton: true }, { buttonPosition: 'relative' as const }])('renders no launcher with %o', (props) => {
    render(<Shell engine={engine} {...props} />)
    expect(screen.queryByRole('button')).toBeNull()
  })

  it('opens the panel of the tab you click', () => {
    render(<Shell engine={engine} initialIsOpen />)
    expect(screen.getByRole('tab', { name: 'Flow' }).getAttribute('aria-selected')).toBe('true')
    fireEvent.click(screen.getByRole('tab', { name: 'Subjects' }))
    expect(screen.getByRole('tab', { name: 'Subjects' }).getAttribute('aria-selected')).toBe('true')
    expect(screen.getByLabelText('subject id')).toBeTruthy()
  })
})
