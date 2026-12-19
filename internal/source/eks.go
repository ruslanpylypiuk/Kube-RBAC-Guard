package source

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/smithy-go"
)

// EKS control-plane logs land in one CloudWatch Logs group per cluster; the
// audit log's streams are named kube-apiserver-audit-<id>.
const eksAuditStreamPrefix = "kube-apiserver-audit-"

// EKSLogGroup is the log group EKS writes a cluster's control-plane logs to.
func EKSLogGroup(cluster string) string { return "/aws/eks/" + cluster + "/cluster" }

// CloudWatch searches the audit streams of one log group with
// FilterLogEvents, which spans every stream, rotated ones included, in time
// order. It needs only logs:FilterLogEvents on the log group.
type CloudWatch struct {
	Client   *cloudwatchlogs.Client
	Region   string
	LogGroup string
}

// NewEKS reads the audit log of an EKS cluster with the default AWS
// credential chain: environment, shared profile (SSO included), IRSA web
// identity, EKS Pod Identity, instance role. An empty region comes from the
// environment or the profile. The SDK does not retry: Cloud retries with
// its own backoff and request budget. A request that takes over a minute,
// a stalled connection, fails and is retried.
func NewEKS(ctx context.Context, region, cluster, logGroup string) (*CloudWatch, error) {
	if logGroup == "" {
		logGroup = EKSLogGroup(cluster)
	}
	opts := []func(*config.LoadOptions) error{config.WithHTTPClient(awshttp.NewBuildableClient().WithTimeout(time.Minute))}
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("eks: load AWS configuration: %w", err)
	}
	if cfg.Region == "" {
		return nil, errors.New("eks: no AWS region: pass --region or set AWS_REGION")
	}
	client := cloudwatchlogs.NewFromConfig(cfg, func(o *cloudwatchlogs.Options) { o.Retryer = aws.NopRetryer{} })
	return &CloudWatch{Client: client, Region: cfg.Region, LogGroup: logGroup}, nil
}

func (c *CloudWatch) ID() string { return "eks:" + c.Region + "/" + c.LogGroup }

func (c *CloudWatch) Search(ctx context.Context, start, end int64, token string) (Page, error) {
	in := &cloudwatchlogs.FilterLogEventsInput{
		LogGroupName:        aws.String(c.LogGroup),
		LogStreamNamePrefix: aws.String(eksAuditStreamPrefix),
		StartTime:           aws.Int64(start),
		EndTime:             aws.Int64(end),
	}
	if token != "" {
		in.NextToken = aws.String(token)
	}
	out, err := c.Client.FilterLogEvents(ctx, in)
	if err != nil {
		return Page{}, classify(ctx, err)
	}
	page := Page{Records: make([]Record, 0, len(out.Events)), Next: aws.ToString(out.NextToken)}
	page.Clock, _ = awsmiddleware.GetServerTime(out.ResultMetadata)
	for _, e := range out.Events {
		r := Record{ID: aws.ToString(e.EventId), Time: aws.ToInt64(e.Timestamp), Arrived: aws.ToInt64(e.IngestionTime), Message: aws.ToString(e.Message)}
		if r.ID == "" {
			sum := sha256.Sum256([]byte(aws.ToString(e.LogStreamName) + "\x00" + r.Message))
			r.ID = hex.EncodeToString(sum[:12])
		}
		page.Records = append(page.Records, r)
	}
	return page, nil
}

// classify marks the errors that lose nothing when the search is asked
// again: throttling (the codes the SDK's own retryer treats as throttling),
// server errors and failed connections. A denied call, a missing log group
// or a bad parameter is returned as it is, and stops the collector.
func classify(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	status := 0
	var re *awshttp.ResponseError
	if errors.As(err, &re) {
		status = re.HTTPStatusCode()
	}
	var api smithy.APIError
	if errors.As(err, &api) {
		code := api.ErrorCode()
		if _, throttled := retry.DefaultThrottleErrorCodes[code]; throttled || status == 429 || status >= 500 {
			return &RetryableError{Code: code, Err: err}
		}
		return fmt.Errorf("eks: FilterLogEvents: %w", err)
	}
	if status >= 500 || status == 429 {
		return &RetryableError{Code: fmt.Sprint(status), Err: err}
	}
	if status >= 400 {
		return fmt.Errorf("eks: FilterLogEvents: %w", err)
	}
	return &RetryableError{Code: "transport", Err: err}
}
