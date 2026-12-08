import { Duration, RemovalPolicy, Stack, StackProps } from 'aws-cdk-lib';
import * as cloudtrail from 'aws-cdk-lib/aws-cloudtrail';
import * as events from 'aws-cdk-lib/aws-events';
import * as targets from 'aws-cdk-lib/aws-events-targets';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as subs from 'aws-cdk-lib/aws-sns-subscriptions';
import { NagSuppressions } from 'cdk-nag';
import { Construct } from 'constructs';
import { GitHubSubjectProps, subjectPrefix } from './github-subject';

export interface DetectionStackProps extends StackProps, GitHubSubjectProps {
  readonly alertEmail?: string;
  /** Create an account trail that records read and write management events. Default true. */
  readonly createTrail?: boolean;
}

/**
 * Alerts on suspicious GitHub OIDC use, based on CloudTrail STS events.
 *
 * Requires a CloudTrail trail that records management events. STS events are logged
 * in the region where the call was made, so deploy this stack in the region your
 * workflows call (use the regional STS endpoint, or us-east-1 for the global one).
 */
export class DetectionStack extends Stack {
  public readonly alertTopic: sns.Topic;

  constructor(scope: Construct, id: string, props: DetectionStackProps) {
    super(scope, id, props);

    // EventBridge only receives CloudTrail events that some trail in the account records.
    // AssumeRoleWithWebIdentity is a read-only event, so the trail must record ReadWriteType ALL.
    if (props.createTrail ?? true) {
      const trailBucket = new s3.Bucket(this, 'TrailBucket', {
        blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
        encryption: s3.BucketEncryption.S3_MANAGED,
        enforceSSL: true,
        lifecycleRules: [{ expiration: Duration.days(90) }],
        removalPolicy: RemovalPolicy.RETAIN,
      });
      new cloudtrail.Trail(this, 'ManagementTrail', {
        bucket: trailBucket,
        isMultiRegionTrail: true,
        includeGlobalServiceEvents: true,
        enableFileValidation: true,
        managementEvents: cloudtrail.ReadWriteType.ALL,
      });
      NagSuppressions.addResourceSuppressions(trailBucket, [
        { id: 'AwsSolutions-S1', reason: 'CloudTrail log bucket; access logging it would create a log loop for a demo.' },
      ]);
    }

    this.alertTopic = new sns.Topic(this, 'CiAlerts', {
      displayName: 'CI OIDC alerts',
      enforceSSL: true,
    });
    if (props.alertEmail) {
      this.alertTopic.addSubscription(new subs.EmailSubscription(props.alertEmail));
    }

    const expectedPrefix = subjectPrefix(props);

    // 1) Any token from this org that STS refused. This is the "probe branch tried and failed" signal.
    const denied = new events.Rule(this, 'DeniedWebIdentity', {
      description: 'AssumeRoleWithWebIdentity failed (AccessDenied or InvalidIdentityToken)',
      eventPattern: {
        source: ['aws.sts'],
        detailType: ['AWS API Call via CloudTrail'],
        detail: {
          eventSource: ['sts.amazonaws.com'],
          eventName: ['AssumeRoleWithWebIdentity'],
          errorCode: [{ exists: true }],
        },
      },
      targets: [new targets.SnsTopic(this.alertTopic)],
    });

    // 2) A successful assume whose subject is not the expected repo + environment.
    const unexpected = new events.Rule(this, 'UnexpectedSubject', {
      description: 'AssumeRoleWithWebIdentity succeeded with an unexpected GitHub subject',
      eventPattern: {
        source: ['aws.sts'],
        detailType: ['AWS API Call via CloudTrail'],
        detail: {
          eventSource: ['sts.amazonaws.com'],
          eventName: ['AssumeRoleWithWebIdentity'],
          errorCode: [{ exists: false }],
          userIdentity: {
            type: ['WebIdentityUser'],
            userName: [{ 'anything-but': { prefix: expectedPrefix } }],
          },
        },
      },
      targets: [new targets.SnsTopic(this.alertTopic)],
    });
  
    // CloudTrail logs AssumeRoleWithWebIdentity as readOnly=true. EventBridge only delivers
    // read-only management events to rules in this state.
    for (const rule of [denied, unexpected]) {
      (rule.node.defaultChild as events.CfnRule).state = 'ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS';
    }
  }
}
