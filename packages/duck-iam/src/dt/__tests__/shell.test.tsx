// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { renderToString } from 'react-dom/server'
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
    // Nothing was closed yet, so the page keeps its focus.
    expect(document.activeElement).toBe(document.body)
    press(LAUNCHER)
    expect(document.activeElement).toBe(screen.getByRole('dialog'))
    press('Close devtools')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(document.activeElement).toBe(screen.getByRole('button', { name: LAUNCHER }))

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

    // The first paint has the limit of the side it is docked to, before any effect runs.
    expect(renderToString(<Shell engine={engine} />)).toContain('aria-valuemax="1800"')
    render(<Shell engine={engine} />)
    expect(screen.getByRole('dialog')).toBeTruthy()
    expect(edge().getAttribute('aria-orientation')).toBe('vertical')
    expect(sizeNow()).toBe(1800)
  })

  it('hands the focus back to the launcher once it can be seen again', () => {
    render(<Shell engine={engine} initialIsOpen />)
    const launcher = screen.getByRole('button', { name: LAUNCHER })
    const hidden: boolean[] = []
    launcher.addEventListener('focus', () => {
      hidden.push(launcher.closest('.hidden') !== null || launcher.dataset.hidden === '1')
    })
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(document.activeElement).toBe(launcher)
    expect(hidden).toEqual([false])
  })

  it.each([
    ['bottom', 'ArrowUp', 'ArrowDown', 'PageUp'],
    ['top', 'ArrowDown', 'ArrowUp', 'PageDown'],
    ['right', 'ArrowLeft', 'ArrowRight', 'PageUp'],
    ['left', 'ArrowRight', 'ArrowLeft', 'PageDown'],
  ] as const)('docked %s, %s moves its edge outwards and %s back', (position, out, back, page) => {
    render(<Shell engine={engine} initialIsOpen position={position} />)
    fireEvent.keyDown(edge(), { key: out })
    expect(sizeNow()).toBe(size + 16)
    fireEvent.keyDown(edge(), { key: back })
    expect(sizeNow()).toBe(size)
    fireEvent.keyDown(edge(), { key: page })
    expect(sizeNow()).toBe(size + 160)
  })

  it('never opens larger than the window, whatever was stored on a larger one', () => {
    window.localStorage.setItem(`${prefix}_SIZE`, '5000')
    render(<Shell engine={engine} initialIsOpen />)
    expect(sizeNow()).toBe(900)
    fireEvent.keyDown(edge(), { key: 'ArrowDown' })
    expect(sizeNow()).toBe(884)
    fireEvent.keyDown(edge(), { key: 'Home' })
    expect(sizeNow()).toBe(min)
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

  it('walks through the tabs with the arrow keys, round the ends', async () => {
    render(<Shell engine={engine} initialIsOpen />)
    const walked = ['ArrowRight', 'ArrowRight', 'End', 'ArrowRight', 'ArrowLeft', 'Home'].map((key) => {
      fireEvent.keyDown(screen.getByRole('tablist'), { key })
      const selected = screen.getAllByRole('tab').filter((tab) => tab.getAttribute('aria-selected') === 'true')
      expect(selected).toEqual([document.activeElement])
      return selected[0]?.textContent
    })
    expect(walked).toEqual(['Decision', 'Policies', 'Metrics', 'Flow', 'Metrics', 'Flow'])
    fireEvent.keyDown(screen.getByRole('tablist'), { key: 'ArrowRight' })
    expect(screen.getByRole('button', { name: 'evaluate' })).toBeTruthy()
    // Any other key is left to the page.
    expect(fireEvent.keyDown(screen.getByRole('tablist'), { key: 'a' })).toBe(true)
    // The Policies panel it passed is still loading its list.
    await act(async () => {})
  })
})
