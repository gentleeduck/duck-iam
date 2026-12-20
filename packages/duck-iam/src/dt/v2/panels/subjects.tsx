'use client'

import { Button } from '@gentleduck/registry-ui/button'
import { ButtonGroup } from '@gentleduck/registry-ui/button-group'
import { FieldDescription, FieldGroup } from '@gentleduck/registry-ui/field'
import { Textarea } from '@gentleduck/registry-ui/textarea'
import { Save, Search, ShieldMinus, ShieldPlus, UserRound } from 'lucide-react'
import React from 'react'
import { isDevtoolsAllowed } from '../../lib/guard'
import { useIamSubjectsPanel } from '../../lib/subjects-panel'
import type { IamEnginePanelProps } from '../../lib/types'
import {
  IamV2Alert,
  IamV2Avatar,
  IamV2Chip,
  IamV2DetailHeader,
  IamV2EmptyDetail,
  IamV2Notice,
  IamV2PaneBody,
  IamV2PaneHeader,
  IamV2Root,
  IamV2Section,
  IamV2Split,
  IamV2TextField,
} from '../components/chrome'
import { IamV2Json } from '../components/json-view'
import { IAM_V2_MONO } from '../lib/tone'

/**
 * Inspects one subject and edits it: assigns/revokes roles and saves attributes through `engine.admin`.
 * SECURITY: this is a role-assignment UI with no authorization, so it must stay behind `isDevtoolsAllowed`.
 */
export function IamSubjectsPanelV2({ engine }: IamEnginePanelProps) {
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
  const fieldId = React.useId()

  // Below every hook so hook order is stable.
  if (!isDevtoolsAllowed(engine)) return null

  return (
    <IamV2Root className="flex-1">
      <IamV2Split
        detail={
          !subjectId ? (
            <IamV2EmptyDetail
              description="Enter a subject id on the left to read and edit its attributes and roles."
              icon={<UserRound />}
              title="No subject selected"
            />
          ) : (
            <>
              <IamV2DetailHeader>
                <IamV2Avatar id={subjectId} />
                <code className={IAM_V2_MONO}>{subjectId}</code>
                {attrs && <IamV2Chip tone="info">{Object.keys(attrs).length} attributes</IamV2Chip>}
              </IamV2DetailHeader>
              <IamV2PaneBody>
                <IamV2Section title="Attributes">
                  {attrs ? (
                    <IamV2Json data={attrs} />
                  ) : (
                    <p className="text-muted-foreground text-xs">Load the subject to read its attributes.</p>
                  )}
                </IamV2Section>
                <IamV2Section defaultOpen={false} title="Edit attributes (JSON)">
                  <div className="flex flex-col gap-2">
                    <Textarea
                      aria-label="Subject attributes as JSON"
                      className="font-mono text-xs"
                      onChange={(e) => setAttrsDraft(e.target.value)}
                      rows={10}
                      value={attrsDraft}
                    />
                    <Button
                      className="h-8 gap-1.5 self-start"
                      disabled={busy}
                      onClick={() => void saveAttrs()}
                      size="sm">
                      <Save size={13} />
                      save attributes
                    </Button>
                    <FieldDescription className="text-[0.6875rem]">
                      Saving adds and changes keys. It removes none.
                    </FieldDescription>
                  </div>
                </IamV2Section>
                <IamV2Section defaultOpen={false} title="Role assignment">
                  <FieldGroup className="gap-3">
                    <div className="grid grid-cols-2 gap-3">
                      <IamV2TextField
                        id={`${fieldId}-role`}
                        label="role id"
                        onChange={setRoleId}
                        placeholder="editor"
                        value={roleId}
                      />
                      <IamV2TextField
                        id={`${fieldId}-scope`}
                        label="scope (optional)"
                        onChange={setScope}
                        placeholder="org-acme"
                        value={scope}
                      />
                    </div>
                    <ButtonGroup aria-label="Role assignment" className="self-start">
                      <Button className="h-8 gap-1.5" disabled={busy} onClick={() => void assign()} size="sm">
                        <ShieldPlus size={13} />
                        assign
                      </Button>
                      <Button
                        className="h-8 gap-1.5"
                        disabled={busy}
                        onClick={() => void revoke()}
                        size="sm"
                        variant="destructive">
                        <ShieldMinus size={13} />
                        revoke
                      </Button>
                    </ButtonGroup>
                    <FieldDescription className="text-[0.6875rem]">
                      Writes straight through <code className="font-mono">engine.admin</code> - the reason this panel is
                      blocked outside development.
                    </FieldDescription>
                  </FieldGroup>
                </IamV2Section>
              </IamV2PaneBody>
            </>
          )
        }
        list={
          <>
            <IamV2PaneHeader title="Lookup" />
            <IamV2PaneBody className="gap-3">
              <IamV2TextField
                id={`${fieldId}-subject`}
                label="subject id"
                onChange={setSubjectId}
                placeholder="user-1"
                value={subjectId}
              />
              <Button className="h-8 gap-1.5" disabled={busy} onClick={() => void load()} size="sm">
                <Search size={13} />
                load subject
              </Button>
              {error && <IamV2Alert tone="error">{error}</IamV2Alert>}
              {status && <IamV2Alert tone="success">{status}</IamV2Alert>}
              {!error && !status && !subjectId && (
                <IamV2Notice title="This panel writes" tone="info">
                  Assigning a role or saving attributes changes the live model through the adapter behind{' '}
                  <code className="font-mono">engine.admin</code>.
                </IamV2Notice>
              )}
            </IamV2PaneBody>
          </>
        }
      />
    </IamV2Root>
  )
}
