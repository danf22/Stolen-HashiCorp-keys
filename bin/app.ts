import { App, Aspects } from 'aws-cdk-lib';
import { AwsSolutionsChecks } from 'cdk-nag';
import { CiIdentityStack } from '../lib/ci-identity-stack';
import { DetectionStack } from '../lib/detection-stack';
import { ProviderMirrorStack } from '../lib/provider-mirror-stack';

const app = new App();

const githubOrg = app.node.getContext('githubOrg') as string;
const githubRepo = app.node.getContext('githubRepo') as string;
const githubEnvironment = app.node.getContext('githubEnvironment') as string;
const githubOwnerId = (app.node.tryGetContext('githubOwnerId') as string) || undefined;
const githubRepoId = (app.node.tryGetContext('githubRepoId') as string) || undefined;
const alertEmail = (app.node.tryGetContext('alertEmail') as string) || undefined;

const env = {
  account: process.env.CDK_DEFAULT_ACCOUNT,
  region: process.env.CDK_DEFAULT_REGION,
};

const mirror = new ProviderMirrorStack(app, 'ProviderMirror', { env });

new CiIdentityStack(app, 'CiIdentity', {
  env,
  githubOrg,
  githubRepo,
  githubOwnerId,
  githubRepoId,
  githubEnvironment,
  mirrorBucket: mirror.bucket,
});

new DetectionStack(app, 'CiDetection', { env, githubOrg, githubRepo, githubOwnerId, githubRepoId, alertEmail });

Aspects.of(app).add(new AwsSolutionsChecks({ verbose: true }));
