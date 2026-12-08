import { App } from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { CiIdentityStack } from '../lib/ci-identity-stack';
import { DetectionStack } from '../lib/detection-stack';
import { ProviderMirrorStack } from '../lib/provider-mirror-stack';

const props = { githubOrg: 'acme', githubRepo: 'infra', githubEnvironment: 'prod' };

function build() {
  const app = new App();
  const mirror = new ProviderMirrorStack(app, 'M');
  const identity = new CiIdentityStack(app, 'I', { ...props, mirrorBucket: mirror.bucket });
  const detection = new DetectionStack(app, 'D', props);
  return { mirror, identity, detection };
}

test('trust policy pins aud and sub to repo + environment', () => {
  const t = Template.fromStack(build().identity);
  t.hasResourceProperties('AWS::IAM::Role', {
    AssumeRolePolicyDocument: {
      Statement: [
        Match.objectLike({
          Action: 'sts:AssumeRoleWithWebIdentity',
          Condition: {
            StringEquals: {
              'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com',
              'token.actions.githubusercontent.com:sub': 'repo:acme/infra:environment:prod',
            },
          },
        }),
      ],
    },
    MaxSessionDuration: 3600,
  });
});

test('trust policy has no wildcard subject', () => {
  const t = Template.fromStack(build().identity);
  const json = JSON.stringify(t.findResources('AWS::IAM::Role'));
  assert.ok(!json.includes('StringLike'));
  assert.ok(!json.includes('repo:acme/infra:*'));
});

test('mirror bucket is private, versioned and TLS-only', () => {
  const t = Template.fromStack(build().mirror);
  t.hasResourceProperties('AWS::S3::Bucket', {
    VersioningConfiguration: { Status: 'Enabled' },
    PublicAccessBlockConfiguration: Match.objectLike({ BlockPublicPolicy: true, RestrictPublicBuckets: true }),
  });
  t.hasResourceProperties('AWS::S3::BucketPolicy', {
    PolicyDocument: { Statement: Match.arrayWith([Match.objectLike({ Effect: 'Deny', Condition: { Bool: { 'aws:SecureTransport': 'false' } } })]) },
  });
});

test('detection rules watch AssumeRoleWithWebIdentity', () => {
  const t = Template.fromStack(build().detection);
  t.resourceCountIs('AWS::Events::Rule', 2);
  t.hasResourceProperties('AWS::Events::Rule', {
    EventPattern: Match.objectLike({ detail: Match.objectLike({ eventName: ['AssumeRoleWithWebIdentity'] }) }),
  });
});
