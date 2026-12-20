import { JsonTree } from '../components/json-tree'
import { DetailEmpty, Section, SplitView } from '../components/layout'
import { Alert, Badge, Button, Field, Input, TextArea } from '../components/ui'
import { isDevtoolsAllowed } from '../lib/guard'
import { useIamDevtoolsStyles } from '../lib/styles'
import { useIamSubjectsPanel } from '../lib/subjects-panel'
import type { IamEnginePanelProps } from '../lib/types'

/**
 * Loads one subject's attributes and edits them and its role assignments through `engine.admin`.
 * SECURITY: writes with no auth of its own and is exported individually, so it runs `isDevtoolsAllowed` itself.
 */
export function IamSubjectsPanel({ engine }: IamEnginePanelProps) {
  useIamDevtoolsStyles()
  const {
    assign,
    attrs,
    attrsDraft,
    busy,
    error,
    load,
    revoke,
    roleId,
    saveAttrs,
    scope,
    setAttrsDraft,
    setRoleId,
    setScope,
    setSubjectId,
    status,
    subjectId,
  } = useIamSubjectsPanel(engine)

  // Below every hook, so the hook order is the same on both branches.
  if (!isDevtoolsAllowed(engine)) return null

  return (
    <SplitView
      left={
        <div className="iam-dt-listshell">
          <div className="iam-dt-listshell__head">
            <h3 className="iam-dt-listshell__title">Lookup</h3>
          </div>
          <div className="iam-dt-pad iam-dt-col">
            <Field label="subject id">
              <Input onChange={(e) => setSubjectId(e.target.value)} placeholder="user-1" value={subjectId} />
            </Field>
            <Button disabled={busy} onClick={load} variant="primary">
              load
            </Button>
            {error && <Alert kind="error">{error}</Alert>}
            {status && <Alert kind="success">{status}</Alert>}
            {attrs && (
              <div className="iam-dt-row">
                <Badge tone="info">{Object.keys(attrs).length} attrs</Badge>
              </div>
            )}
          </div>
        </div>
      }
      right={
        !subjectId ? (
          <DetailEmpty message="Enter a subject id to inspect." />
        ) : (
          <div className="iam-dt-detail">
            <div className="iam-dt-detail__head">
              <code>{subjectId}</code>
            </div>
            <Section title="Snapshot">
              {attrs ? (
                <JsonTree data={attrs} defaultOpen />
              ) : (
                <p className="iam-dt-mute" style={{ fontSize: 11 }}>
                  Load to view.
                </p>
              )}
            </Section>
            <Section defaultOpen={false} title="Edit attributes (JSON)">
              <div className="iam-dt-col">
                <TextArea
                  aria-label="Subject attributes as JSON"
                  onChange={(e) => setAttrsDraft(e.target.value)}
                  rows={10}
                  value={attrsDraft}
                />
                <Button disabled={busy} onClick={saveAttrs} variant="primary">
                  save
                </Button>
                <p className="iam-dt-mute" style={{ fontSize: 11 }}>
                  Saving adds and changes keys. It removes none.
                </p>
              </div>
            </Section>
            <Section defaultOpen={false} title="Role assignment">
              <div className="iam-dt-col">
                <div className="iam-dt-grid-2">
                  <Field label="role id">
                    <Input onChange={(e) => setRoleId(e.target.value)} placeholder="editor" value={roleId} />
                  </Field>
                  <Field label="scope (optional)">
                    <Input onChange={(e) => setScope(e.target.value)} placeholder="org-acme" value={scope} />
                  </Field>
                </div>
                <div className="iam-dt-row">
                  <Button disabled={busy} onClick={assign} variant="primary">
                    assign
                  </Button>
                  <Button disabled={busy} onClick={revoke} variant="danger">
                    revoke
                  </Button>
                </div>
              </div>
            </Section>
          </div>
        )
      }
    />
  )
}
