import { Duration, Stack, StackProps } from 'aws-cdk-lib';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as s3 from 'aws-cdk-lib/aws-s3';
import { NagSuppressions } from 'cdk-nag';
import { Construct } from 'constructs';

export interface CiIdentityStackProps extends StackProps {
  readonly githubOrg: string;
  readonly githubRepo: string;
  /** GitHub Environment the deploy job must run in (protected by required reviewers). */
  readonly githubEnvironment: string;
  /** Bucket that holds the reviewed Terraform provider mirror. */
  readonly mirrorBucket: s3.IBucket;
}

/**
 * GitHub Actions -> AWS federation with no static keys.
 *
 * The trust policy pins `aud` and `sub` to one repo and one GitHub Environment.
 * A workflow on an attacker-pushed branch (like `probe-6404-*` in the HashiCorp
 * incident) gets an OIDC token with a different `sub`, so STS refuses it.
 */
export class CiIdentityStack extends Stack {
  public readonly deployRole: iam.Role;
  public readonly allowedSubject: string;

  constructor(scope: Construct, id: string, props: CiIdentityStackProps) {
    super(scope, id, props);

    const provider = new iam.OidcProviderNative(this, 'GitHubOidc', {
      url: 'https://token.actions.githubusercontent.com',
      clientIds: ['sts.amazonaws.com'],
    });

    this.allowedSubject = `repo:${props.githubOrg}/${props.githubRepo}:environment:${props.githubEnvironment}`;

    // Hard ceiling on what any CI role can ever do, even if its policy is widened later.
    const boundary = new iam.ManagedPolicy(this, 'CiPermissionBoundary', {
      description: 'Permission boundary for CI roles. Allows only the provider mirror bucket.',
      statements: [
        new iam.PolicyStatement({
          sid: 'AllowMirrorBucketOnly',
          effect: iam.Effect.ALLOW,
          actions: ['s3:GetObject', 's3:PutObject', 's3:ListBucket', 's3:GetBucketLocation'],
          resources: [props.mirrorBucket.bucketArn, props.mirrorBucket.arnForObjects('*')],
        }),
        new iam.PolicyStatement({
          sid: 'DenyIamAndOrganizations',
          effect: iam.Effect.DENY,
          actions: ['iam:*', 'organizations:*', 'account:*'],
          resources: ['*'],
        }),
      ],
    });

    this.deployRole = new iam.Role(this, 'GitHubDeployRole', {
      description: `Assumed by GitHub Actions only for ${this.allowedSubject}`,
      maxSessionDuration: Duration.hours(1),
      permissionsBoundary: boundary,
      assumedBy: new iam.WebIdentityPrincipal(provider.oidcProviderArn, {
        StringEquals: {
          'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com',
          'token.actions.githubusercontent.com:sub': this.allowedSubject,
        },
      }),
    });

    // Explicit actions instead of grantReadWrite(), which adds wildcards like s3:GetObject*.
    this.deployRole.addToPolicy(
      new iam.PolicyStatement({
        actions: ['s3:ListBucket', 's3:GetBucketLocation'],
        resources: [props.mirrorBucket.bucketArn],
      }),
    );
    this.deployRole.addToPolicy(
      new iam.PolicyStatement({
        actions: ['s3:GetObject', 's3:PutObject'],
        resources: [props.mirrorBucket.arnForObjects('providers/*')],
      }),
    );

    NagSuppressions.addResourceSuppressions(
      [boundary, this.deployRole],
      [
        {
          id: 'AwsSolutions-IAM5',
          reason: 'Scoped to objects under the provider mirror bucket; the key prefix is the only wildcard.',
          appliesTo: [{ regex: '/^Resource::.*MirrorBucket.*\\.Arn>/(providers/)?\\*$/' }],
        },
      ],
      true,
    );
  }
}
